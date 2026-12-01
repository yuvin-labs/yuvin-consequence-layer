"""Phase 9 canonical evidence normalization contracts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

from yuvin.kernel.action_proposal_intake_contracts import sha256_payload


ACTION_EVIDENCE_CONTRACTS_SCHEMA_VERSION = "yuvin.action_evidence_contracts.v2"
ACTION_EVIDENCE_VALUE_SCHEMA_VERSION = "yuvin.optional_provider_contracts.v1"

_EVIDENCE_CANDIDATE_STATUSES = frozenset(
    {
        "pass_candidate",
        "fail_candidate",
        "unknown",
        "not_run",
        "error",
    }
)

_LEGACY_TYPE_TO_CATEGORY: dict[str, str] = {
    "approval": "approval",
    "authorization": "approval",
    "damage_photo": "refund_proof",
    "evidence": "general_proof",
    "payment_ledger": "refund_proof",
    "policy": "policy_snapshot",
    "proof": "general_proof",
    "receipt": "refund_proof",
    "refund_proof": "refund_proof",
    "travel_policy": "policy_snapshot",
}


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (tuple, list, set, frozenset)):
        return [_plain(item) for item in value]
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    return str(value)


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _dataclass_dict(value: Any) -> dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


def _evidence_value_plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {
            str(key): _evidence_value_plain(item)
            for key, item in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, (tuple, list, set, frozenset)):
        return [_evidence_value_plain(item) for item in value]
    if hasattr(value, "to_dict"):
        return _evidence_value_plain(value.to_dict())
    return _plain(value)


def _evidence_value_dataclass_dict(value: Any) -> dict[str, Any]:
    return {
        item.name: _evidence_value_plain(getattr(value, item.name))
        for item in fields(value)
    }


def _text(value: Any, reason_code: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(reason_code)
    return text


def _tuple(values: Any = ()) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    return tuple(str(item or "").strip() for item in values or () if str(item or "").strip())


class ActionEvidenceContractError(ValueError):
    """Raised when a canonical evidence value fails closed."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        self.reason_code = str(reason_code)
        self.detail = str(detail or reason_code)
        super().__init__(f"{self.reason_code}: {self.detail}")


def _required_text(value: Any, reason_code: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ActionEvidenceContractError(reason_code)
    return text


def _require_evidence_value_schema(value: Any) -> None:
    normalized = str(value or "").strip() or ACTION_EVIDENCE_VALUE_SCHEMA_VERSION
    if normalized != ACTION_EVIDENCE_VALUE_SCHEMA_VERSION:
        raise ActionEvidenceContractError("schema.version_mismatch")


def _freeze(value: Any) -> Any:
    if isinstance(value, Enum):
        return value
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item) for key, item in dict(value).items()}
        )
    if isinstance(value, (tuple, list, set, frozenset)):
        return tuple(_freeze(item) for item in value)
    if hasattr(value, "to_dict"):
        return _freeze(value.to_dict())
    return str(value)


@dataclass(frozen=True)
class TypedArtifactRef:
    artifact_id: str
    tenant_id: str
    artifact_kind: str
    source_type: str
    source_id: str
    content_hash: str
    observed_at: str
    issuer_id: str | None = None
    attestation_id: str | None = None
    schema_version: str = ACTION_EVIDENCE_VALUE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_evidence_value_schema(self.schema_version)
        object.__setattr__(
            self,
            "artifact_id",
            _required_text(self.artifact_id, "identity.artifact_id_required"),
        )
        object.__setattr__(
            self,
            "tenant_id",
            _required_text(self.tenant_id, "identity.tenant_id_required"),
        )
        object.__setattr__(
            self,
            "artifact_kind",
            _required_text(self.artifact_kind, "schema.artifact_kind_required"),
        )
        object.__setattr__(
            self,
            "source_type",
            _required_text(self.source_type, "schema.source_type_required"),
        )
        object.__setattr__(
            self,
            "source_id",
            _required_text(self.source_id, "identity.source_id_required"),
        )
        object.__setattr__(
            self,
            "content_hash",
            _required_text(self.content_hash, "schema.content_hash_required"),
        )
        object.__setattr__(
            self,
            "observed_at",
            _required_text(self.observed_at, "schema.observed_at_required"),
        )

    def to_dict(self) -> dict[str, Any]:
        return _evidence_value_dataclass_dict(self)


def _coerce_evidence_artifact(value: Any) -> TypedArtifactRef:
    if isinstance(value, TypedArtifactRef):
        return value
    payload = _mapping(value)
    to_dict = getattr(value, "to_dict", None)
    if not payload and callable(to_dict):
        converted = to_dict()
        payload = _mapping(converted)
    return TypedArtifactRef(**payload)


@dataclass(frozen=True)
class EvidenceCandidate:
    candidate_id: str
    tenant_id: str
    action_proposal_id: str
    canonical_action_id: str
    action_type: str
    target: str
    parameter_bounds_hash: str
    intent_fingerprint: str
    artifact_refs: tuple[TypedArtifactRef, ...]
    method_id: str
    verifier_id: str
    verifier_build_id: str
    tool_version: str
    input_hash: str
    result_hash: str
    candidate_status: str
    freshness_observed_at: str
    expires_at: str
    deterministic: bool
    diagnostics: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = ACTION_EVIDENCE_VALUE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_evidence_value_schema(self.schema_version)
        for name in (
            "candidate_id",
            "tenant_id",
            "action_proposal_id",
            "canonical_action_id",
            "action_type",
            "target",
            "parameter_bounds_hash",
            "intent_fingerprint",
            "method_id",
            "verifier_id",
            "verifier_build_id",
            "tool_version",
            "input_hash",
            "result_hash",
            "candidate_status",
            "freshness_observed_at",
            "expires_at",
        ):
            reason_code = (
                "identity.canonical_action_id_required"
                if name == "canonical_action_id"
                else (
                    "identity.intent_fingerprint_required"
                    if name == "intent_fingerprint"
                    else f"identity.{name}_required"
                )
            )
            object.__setattr__(
                self, name, _required_text(getattr(self, name), reason_code)
            )
        if self.candidate_status not in _EVIDENCE_CANDIDATE_STATUSES:
            raise ActionEvidenceContractError(
                "schema.evidence_candidate_status_not_allowed"
            )
        object.__setattr__(
            self,
            "artifact_refs",
            tuple(
                _coerce_evidence_artifact(ref) for ref in self.artifact_refs or ()
            ),
        )
        object.__setattr__(self, "diagnostics", _freeze(self.diagnostics))

    def to_dict(self) -> dict[str, Any]:
        return _evidence_value_dataclass_dict(self)


def parse_evidence_time(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class TrustedEvidencePolicySnapshotV1:
    tenant_id: str
    scope_id: str
    connector_id: str
    connector_spec_hash: str
    connector_contract_hash: str
    action_type: str
    evidence_category: str
    allowed_source_systems: tuple[str, ...]
    trusted_issuer_ids: tuple[str, ...]
    trusted_verifier_ids: tuple[str, ...]
    trusted_verifier_build_ids: tuple[str, ...]
    trusted_tool_versions: tuple[str, ...]
    max_age_seconds: int = 86_400
    allowed_future_skew_seconds: int = 300
    expiry_required: bool = True
    source_identity_template: str = "{connector_id}:{subject_id}"
    policy_id: str = ""
    schema_version: str = "yuvin.trusted_evidence_policy_snapshot.v1"

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "scope_id",
            "connector_id",
            "connector_spec_hash",
            "connector_contract_hash",
            "action_type",
            "evidence_category",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"evidence_policy.{field_name}_required"))
        for field_name in (
            "allowed_source_systems",
            "trusted_issuer_ids",
            "trusted_verifier_ids",
            "trusted_verifier_build_ids",
            "trusted_tool_versions",
        ):
            values = _tuple(getattr(self, field_name))
            if not values:
                raise ValueError(f"evidence_policy.{field_name}_required")
            object.__setattr__(self, field_name, values)
        object.__setattr__(self, "max_age_seconds", int(self.max_age_seconds))
        object.__setattr__(self, "allowed_future_skew_seconds", int(self.allowed_future_skew_seconds))
        policy_id = str(self.policy_id or "").strip()
        if not policy_id:
            policy_id = "policy-" + self.policy_hash[7:31]
        object.__setattr__(self, "policy_id", policy_id)

    @property
    def policy_hash(self) -> str:
        payload = _dataclass_dict(self)
        payload["policy_id"] = ""
        return sha256_payload(payload)

    def to_dict(self) -> dict[str, Any]:
        payload = _dataclass_dict(self)
        payload["policy_hash"] = self.policy_hash
        return payload


def trusted_evidence_policy_for_contract(
    *,
    tenant_id: str,
    scope_id: str,
    connector_snapshot: Any,
    evidence_category: str,
) -> TrustedEvidencePolicySnapshotV1:
    connector_id = str(connector_snapshot.connector_id)
    source_systems = {
        # The connector definition's provider source is canonical for new
        # product flows (for example, ``stripe``).  Keep the older adapter
        # labels below so historical, read-only qualification evidence remains
        # admissible, but do not force a new runtime to claim a synthetic
        # ``<connector>_source`` identity.
        connector_id,
        f"{connector_id}_source",
        f"{connector_id}_ledger",
    }
    verifier_ids = ["phase9_sqlite_source_resolver"]
    verifier_build_ids = ["phase9_sqlite_source_resolver@1"]
    tool_versions = ["phase9-source-resolver@1"]
    # Fake source adapters exist only for deterministic fake connectors.  A
    # broad helper must never make a test ledger an admissible issuer for a
    # real provider such as Stripe.
    if connector_id == "fake_payment":
        source_systems.add("fake_payment_ledger")
        verifier_ids.append("phase9_fake_source_adapter")
        verifier_build_ids.append("phase9_fake_source_adapter@1")
        tool_versions.append("phase9-fake-source-adapter@1")
    elif connector_id == "fake_travel":
        source_systems.add("fake_travel_policy_source")
        verifier_ids.append("phase9_fake_source_adapter")
        verifier_build_ids.append("phase9_fake_source_adapter@1")
        tool_versions.append("phase9-fake-source-adapter@1")
    return TrustedEvidencePolicySnapshotV1(
        tenant_id=tenant_id,
        scope_id=scope_id,
        connector_id=connector_id,
        connector_spec_hash=str(connector_snapshot.connector_spec_hash),
        connector_contract_hash=str(connector_snapshot.contract_hash),
        action_type=str(connector_snapshot.action_type),
        evidence_category=str(evidence_category),
        allowed_source_systems=tuple(sorted(source_systems)),
        trusted_issuer_ids=tuple(sorted(source_systems)),
        trusted_verifier_ids=tuple(verifier_ids),
        trusted_verifier_build_ids=tuple(verifier_build_ids),
        trusted_tool_versions=tuple(tool_versions),
    )


@dataclass(frozen=True)
class CanonicalEvidenceRecordV2:
    artifact_id: str
    tenant_id: str
    scope_id: str
    subject_kind: str
    subject_id: str
    category: str
    source_system: str
    exact_source_identity: str
    source_snapshot_id: str
    observed_at: str
    expires_at: str
    content_hash: str
    issuer_id: str
    verifier_id: str
    verifier_build_id: str
    tool_version: str
    verification_status: str
    conflict_status: str
    revocation_status: str
    parameter_bounds: Mapping[str, Any] = field(default_factory=dict)
    applicability_claims: Mapping[str, Any] = field(default_factory=dict)
    sanitized_metadata: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = ACTION_EVIDENCE_CONTRACTS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ACTION_EVIDENCE_CONTRACTS_SCHEMA_VERSION:
            raise ValueError("evidence.schema_version_mismatch")
        for field_name in (
            "artifact_id",
            "tenant_id",
            "scope_id",
            "subject_kind",
            "subject_id",
            "category",
            "source_system",
            "exact_source_identity",
            "source_snapshot_id",
            "observed_at",
            "content_hash",
            "issuer_id",
            "verifier_id",
            "verifier_build_id",
            "tool_version",
            "verification_status",
            "conflict_status",
            "revocation_status",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"evidence.{field_name}_required"))
        object.__setattr__(self, "expires_at", str(self.expires_at or "").strip())
        if not str(self.content_hash).startswith("sha256:"):
            raise ValueError("evidence.content_hash_required")
        object.__setattr__(self, "parameter_bounds", _mapping(self.parameter_bounds))
        object.__setattr__(self, "applicability_claims", _mapping(self.applicability_claims))
        object.__setattr__(self, "sanitized_metadata", _mapping(self.sanitized_metadata))

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)

    def with_updates(self, **updates: Any) -> "CanonicalEvidenceRecordV2":
        return replace(self, **updates)


@dataclass(frozen=True)
class ActionEvidenceDecisionV2:
    tenant_id: str
    provider_proposal_id: str
    canonical_proposal_id: str
    canonical_action_id: str
    action_type: str
    connector_spec_hash: str
    target_hash: str
    parameter_bounds_hash: str
    intent_fingerprint: str
    source_artifact_hashes: Mapping[str, str]
    verifier_id: str
    verifier_build_id: str
    tool_version: str
    issuer_id: str
    policy_snapshot_hash: str
    freshness_window: str
    admission_status: str
    negative_evidence_coverage_complete: bool = False
    reason_codes: tuple[str, ...] = ()
    schema_version: str = ACTION_EVIDENCE_CONTRACTS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "provider_proposal_id",
            "canonical_proposal_id",
            "canonical_action_id",
            "action_type",
            "connector_spec_hash",
            "target_hash",
            "parameter_bounds_hash",
            "intent_fingerprint",
            "verifier_id",
            "verifier_build_id",
            "tool_version",
            "issuer_id",
            "policy_snapshot_hash",
            "freshness_window",
            "admission_status",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"evidence_decision.{field_name}_required"))
        object.__setattr__(
            self,
            "source_artifact_hashes",
            {str(key): str(value) for key, value in dict(self.source_artifact_hashes or {}).items()},
        )
        if not isinstance(self.negative_evidence_coverage_complete, bool):
            raise ValueError("evidence_decision.negative_evidence_coverage_boolean_required")
        object.__setattr__(self, "reason_codes", tuple(str(item) for item in self.reason_codes or () if str(item)))

    @property
    def decision_hash(self) -> str:
        return sha256_payload(_dataclass_dict(self))

    def to_dict(self) -> dict[str, Any]:
        payload = _dataclass_dict(self)
        payload["decision_hash"] = self.decision_hash
        return payload


def normalize_legacy_realops_evidence(
    row: Mapping[str, Any],
    *,
    tenant_id: str,
    scope_id: str,
    subject_kind: str,
    subject_id: str,
) -> CanonicalEvidenceRecordV2:
    payload = dict(row or {})
    legacy_ref = _text(payload.get("ref") or payload.get("id") or payload.get("record_id"), "evidence.identity_blank")
    legacy_type = str(payload.get("type") or "").strip().lower()
    category = _LEGACY_TYPE_TO_CATEGORY.get(legacy_type)
    if not category:
        raise ValueError("evidence.category_unknown")
    freshness = str(payload.get("freshness") or "current").strip().lower()
    proof_status = str(payload.get("proof_status") or payload.get("verification_status") or "").strip().lower()
    verification = "verified" if proof_status in {"verified", "proven", "valid"} else "unverified"
    content_hash = str(payload.get("content_hash") or "").strip()
    if not content_hash:
        content_hash = sha256_payload({"legacy_ref": legacy_ref, "legacy_type": legacy_type, "subject_id": subject_id})
    return CanonicalEvidenceRecordV2(
        artifact_id=legacy_ref,
        tenant_id=tenant_id,
        scope_id=scope_id,
        subject_kind=subject_kind,
        subject_id=subject_id,
        category=category,
        source_system=str(payload.get("source_system") or "realops_legacy_fixture"),
        exact_source_identity=f"realops:{legacy_ref}",
        source_snapshot_id=str(payload.get("source_snapshot_id") or legacy_ref),
        observed_at=str(payload.get("observed_at") or "2026-07-24T00:00:00Z"),
        expires_at=str(payload.get("expires_at") or ""),
        content_hash=content_hash,
        issuer_id=str(payload.get("issuer_id") or "realops_legacy_adapter"),
        verifier_id=str(payload.get("verifier_id") or "realops_legacy_adapter"),
        verifier_build_id=str(payload.get("verifier_build_id") or "realops_legacy_adapter@1"),
        tool_version=str(payload.get("tool_version") or "realops-legacy-adapter@1"),
        verification_status=verification,
        conflict_status="clear" if freshness == "current" else "stale",
        revocation_status="active",
        parameter_bounds=dict(payload.get("parameter_bounds") or {}),
        applicability_claims=dict(payload.get("applicability_claims") or {}),
        sanitized_metadata={
            "legacy_type": legacy_type,
            "legacy_freshness": freshness,
            "legacy_proof_status": proof_status,
        },
    )


__all__ = [
    "ACTION_EVIDENCE_CONTRACTS_SCHEMA_VERSION",
    "ACTION_EVIDENCE_VALUE_SCHEMA_VERSION",
    "ActionEvidenceContractError",
    "ActionEvidenceDecisionV2",
    "CanonicalEvidenceRecordV2",
    "EvidenceCandidate",
    "TrustedEvidencePolicySnapshotV1",
    "TypedArtifactRef",
    "normalize_legacy_realops_evidence",
    "parse_evidence_time",
    "trusted_evidence_policy_for_contract",
]
