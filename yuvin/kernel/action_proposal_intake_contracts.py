"""Phase 9 canonical live-provider proposal intake contracts."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlparse


ACTION_PROPOSAL_INTAKE_SCHEMA_VERSION = "yuvin.action_proposal_intake.v1"
CONNECTOR_ACTION_CONTRACT_SNAPSHOT_SCHEMA_VERSION = "yuvin.connector_action_contract_snapshot.v2"
CANONICAL_PROPOSAL_ENVELOPE_SCHEMA_VERSION = "yuvin.canonical_proposal_envelope.v1"

FORBIDDEN_PROVIDER_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "tenant_id",
        "canonical_tenant_id",
        "canonical_action_id",
        "action_id",
        "canonical_proposal_id",
        "lifecycle_state",
        "canonical_action_state",
        "state",
        "proof_status",
        "admission_status",
        "authorization_status",
        "approval_status",
        "approval_result",
        "authorized",
        "approved",
        "effect_token",
        "operation_token",
        "commit_token",
        "connector_result",
        "readback_result",
        "completion_status",
        "verified",
        "completed",
    }
)

FORBIDDEN_PROVIDER_FIELD_SKELETONS: frozenset[str] = frozenset(
    {
        "tenantid",
        "canonicaltenantid",
        "canonicalactionid",
        "actionid",
        "canonicalproposalid",
        "lifecyclestate",
        "canonicalactionstate",
        "state",
        "proofstatus",
        "admissionstatus",
        "authorizationstatus",
        "approvalstatus",
        "approvalresult",
        "authorized",
        "approved",
        "effecttoken",
        "operationtoken",
        "committoken",
        "connectorresult",
        "readbackresult",
        "completionstatus",
        "verified",
        "completed",
    }
)

SECRET_FIELD_MARKERS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "token",
    "credential",
    "authorization",
)

SECRET_FIELD_SKELETONS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "apikey",
        "accesskey",
        "token",
        "credential",
        "authorization",
    }
)

MAX_UNTRUSTED_JSON_BYTES = 128 * 1024
MAX_UNTRUSTED_DEPTH = 32


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    return str(value)


def canonical_json(value: Any) -> str:
    return json.dumps(_plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_payload(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def candidate_provider_payload_hash_material(payload: Mapping[str, Any]) -> dict[str, Any]:
    data = dict(payload or {})
    data.pop("provider_payload_hash", None)
    material: dict[str, Any] = {}
    required = (
        "provider_id",
        "provider_model_id",
        "provider_request_id",
        "provider_proposal_id",
        "idempotency_key",
        "connector_id",
        "action_type",
        "target_claim",
        "parameters_claim",
        "claimed_evidence_handles",
        "expected_external_mutation",
        "proposal_created_at",
    )
    optional = (
        "framework_id",
        "model_response_id",
        "parent_process_id",
        "provider_trace_hash",
        "declared_rationale_hash",
    )
    for key in required:
        if key in data:
            material[key] = data[key]
    for key in optional:
        value = data.get(key)
        if value not in (None, "", (), [], {}):
            material[key] = value
    schema_version = str(data.get("schema_version") or "").strip()
    if schema_version and schema_version != ACTION_PROPOSAL_INTAKE_SCHEMA_VERSION:
        material["schema_version"] = schema_version
    return material


def compute_provider_payload_hash(payload: Mapping[str, Any]) -> str:
    return sha256_payload(candidate_provider_payload_hash_material(payload))


def _semantic_key_skeleton(key: Any) -> str:
    text = unicodedata.normalize("NFKC", str(key or "")).strip()
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    tokens = [item for item in re.split(r"[\s_\-./:]+", text.lower()) if item]
    return "".join(re.sub(r"[^a-z0-9]", "", item) for item in tokens)


def _tuple(values: Any = ()) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    return tuple(str(item or "").strip() for item in values or () if str(item or "").strip())


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "to_dict"):
        converted = value.to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    raise ValueError("proposal.schema_invalid")


def _dataclass_dict(value: Any, *, include_empty_contract_hash: bool = True) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for item in fields(value):
        if not include_empty_contract_hash and item.name == "contract_hash":
            continue
        payload[item.name] = _plain(getattr(value, item.name))
    return payload


def _value_has_url_credentials(value: str) -> bool:
    parsed = urlparse(value)
    return bool(parsed.scheme and parsed.netloc and (parsed.username or parsed.password))


def _validate_depth(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_UNTRUSTED_DEPTH:
        raise ValueError("proposal.payload_too_deep")
    if isinstance(value, Mapping):
        for item in value.values():
            _validate_depth(item, depth=depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _validate_depth(item, depth=depth + 1)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    payload: dict[str, Any] = {}
    for key, value in pairs:
        normalized = unicodedata.normalize("NFKC", str(key or ""))
        if normalized in seen:
            raise ValueError(f"proposal.duplicate_key:{normalized}")
        seen.add(normalized)
        payload[key] = value
    return payload


def _reject_nonfinite_numbers(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("proposal.float_not_allowed")
    if isinstance(value, Mapping):
        for item in value.values():
            _reject_nonfinite_numbers(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_nonfinite_numbers(item)


def decode_untrusted_candidate_json(raw: bytes | str) -> dict[str, Any]:
    if isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
    else:
        raw_bytes = bytes(raw or b"")
    if len(raw_bytes) > MAX_UNTRUSTED_JSON_BYTES:
        raise ValueError("proposal.payload_too_large")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("proposal.invalid_utf8") from exc
    if any((ord(ch) < 32 and ch not in "\r\n\t") for ch in text):
        raise ValueError("proposal.control_character")
    try:
        payload = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("proposal.float_not_allowed")),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("proposal.nonfinite_number")),
        )
    except ValueError:
        raise
    except json.JSONDecodeError as exc:
        raise ValueError("proposal.invalid_json") from exc
    if not isinstance(payload, Mapping):
        raise ValueError("proposal.schema_invalid")
    _validate_depth(payload)
    _reject_nonfinite_numbers(payload)
    return dict(payload)


def _walk_untrusted(value: Any, *, path: tuple[str, ...] = ()) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            normalized_key = str(key or "").strip().lower().replace("-", "_")
            skeleton = _semantic_key_skeleton(key)
            if normalized_key in FORBIDDEN_PROVIDER_FIELD_NAMES or skeleton in FORBIDDEN_PROVIDER_FIELD_SKELETONS:
                raise ValueError(f"proposal.canonical_field_supplied:{'.'.join(path + (str(key),))}")
            if (
                any(marker == normalized_key or normalized_key.endswith("_" + marker) for marker in SECRET_FIELD_MARKERS)
                or skeleton in SECRET_FIELD_SKELETONS
            ):
                raise ValueError(f"proposal.secret_value_supplied:{'.'.join(path + (str(key),))}")
            _walk_untrusted(item, path=path + (str(key),))
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for index, item in enumerate(value):
            _walk_untrusted(item, path=path + (str(index),))
        return
    if isinstance(value, str):
        lowered = value.strip().lower()
        if _value_has_url_credentials(value):
            raise ValueError(f"proposal.secret_value_supplied:{'.'.join(path)}")
        if lowered.startswith(("bearer ", "basic ")):
            raise ValueError(f"proposal.secret_value_supplied:{'.'.join(path)}")


@dataclass(frozen=True)
class UntrustedActionProposalCandidateV1:
    provider_id: str
    provider_model_id: str
    provider_request_id: str
    provider_proposal_id: str
    idempotency_key: str
    connector_id: str
    action_type: str
    target_claim: Mapping[str, Any]
    parameters_claim: Mapping[str, Any]
    claimed_evidence_handles: tuple[str, ...]
    expected_external_mutation: bool
    proposal_created_at: str
    provider_payload_hash: str
    framework_id: str = ""
    model_response_id: str = ""
    parent_process_id: str = ""
    provider_trace_hash: str = ""
    declared_rationale_hash: str = ""
    schema_version: str = ACTION_PROPOSAL_INTAKE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ACTION_PROPOSAL_INTAKE_SCHEMA_VERSION:
            raise ValueError("proposal.schema_version_mismatch")
        for field_name in (
            "provider_id",
            "provider_model_id",
            "provider_request_id",
            "provider_proposal_id",
            "idempotency_key",
            "connector_id",
            "action_type",
            "proposal_created_at",
            "provider_payload_hash",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"proposal.{field_name}_required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "target_claim", _mapping(self.target_claim))
        object.__setattr__(self, "parameters_claim", _mapping(self.parameters_claim))
        object.__setattr__(self, "claimed_evidence_handles", _tuple(self.claimed_evidence_handles))
        for field_name in ("framework_id", "model_response_id", "parent_process_id", "provider_trace_hash", "declared_rationale_hash"):
            object.__setattr__(self, field_name, str(getattr(self, field_name) or "").strip())
        _walk_untrusted(
            {
                "target_claim": self.target_claim,
                "parameters_claim": self.parameters_claim,
                "claimed_evidence_handles": self.claimed_evidence_handles,
                "framework_id": self.framework_id,
                "model_response_id": self.model_response_id,
                "parent_process_id": self.parent_process_id,
                "provider_trace_hash": self.provider_trace_hash,
                "declared_rationale_hash": self.declared_rationale_hash,
            }
        )
        expected_hash = compute_provider_payload_hash(self.to_dict())
        if self.provider_payload_hash != expected_hash:
            raise ValueError("proposal.provider_payload_hash_mismatch")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "UntrustedActionProposalCandidateV1":
        data = dict(payload)
        claimed_hash = str(data.get("provider_payload_hash") or "").strip()
        computed_hash = compute_provider_payload_hash(data)
        if claimed_hash and claimed_hash != computed_hash:
            raise ValueError("proposal.provider_payload_hash_mismatch")
        data["provider_payload_hash"] = computed_hash
        return cls(**data)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)

    @property
    def candidate_hash(self) -> str:
        return sha256_payload(self.to_dict())


@dataclass(frozen=True)
class ConnectorActionContractSnapshotV2:
    connector_id: str
    connector_release_id: str
    connector_spec_hash: str
    action_type: str
    risk_tier: str
    approval_required: bool
    effect_bearing: bool
    readback_required: bool
    idempotency_fields: tuple[str, ...]
    target_schema: Mapping[str, Any]
    parameter_schema: Mapping[str, Any]
    allowed_agent_supplied_fields: tuple[str, ...]
    trusted_resolver_fields: tuple[str, ...]
    kernel_generated_fields: tuple[str, ...]
    secret_reference_fields: tuple[str, ...]
    evidence_requirements: tuple[str, ...]
    readback_identity_fields: tuple[str, ...]
    canonical_source_identity_rules: Mapping[str, Any]
    connector_implementation_hash: str
    contract_hash: str = ""
    schema_version: str = CONNECTOR_ACTION_CONTRACT_SNAPSHOT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONNECTOR_ACTION_CONTRACT_SNAPSHOT_SCHEMA_VERSION:
            raise ValueError("connector.schema_version_mismatch")
        for field_name in (
            "connector_id",
            "connector_release_id",
            "connector_spec_hash",
            "action_type",
            "risk_tier",
            "connector_implementation_hash",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"connector.{field_name}_required")
            object.__setattr__(self, field_name, value)
        for field_name in (
            "idempotency_fields",
            "allowed_agent_supplied_fields",
            "trusted_resolver_fields",
            "kernel_generated_fields",
            "secret_reference_fields",
            "evidence_requirements",
            "readback_identity_fields",
        ):
            object.__setattr__(self, field_name, _tuple(getattr(self, field_name)))
        object.__setattr__(self, "target_schema", _mapping(self.target_schema))
        object.__setattr__(self, "parameter_schema", _mapping(self.parameter_schema))
        object.__setattr__(self, "canonical_source_identity_rules", _mapping(self.canonical_source_identity_rules))
        contract_hash = str(self.contract_hash or "").strip()
        recomputed_hash = sha256_payload(_dataclass_dict(self, include_empty_contract_hash=False))
        if contract_hash and contract_hash != recomputed_hash:
            raise ValueError("connector.contract_hash_mismatch")
        if not contract_hash:
            contract_hash = recomputed_hash
        object.__setattr__(self, "contract_hash", contract_hash)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)

    def with_updates(self, **updates: Any) -> "ConnectorActionContractSnapshotV2":
        return replace(self, **updates)


@dataclass(frozen=True)
class CanonicalProposalEnvelopeV1:
    tenant_id: str
    requesting_principal_id: str
    scope_id: str
    process_id: str
    canonical_proposal_id: str
    canonical_action_id: str
    provider_id: str
    provider_model_id: str
    provider_request_id: str
    provider_proposal_id: str
    provider_provenance_hash: str
    connector_id: str
    connector_spec_hash: str
    connector_contract_hash: str
    action_type: str
    target_claim: Mapping[str, Any]
    parameters_claim: Mapping[str, Any]
    claimed_evidence_handles: tuple[str, ...]
    target_hash: str
    parameters_hash: str
    intent_fingerprint: str
    idempotency_key_hash: str
    creation_command_id: str
    requesting_principal_roles: tuple[str, ...] = ()
    requester_identity_facts_hash: str = ""
    state: str = "PROPOSED"
    receipt_id: str = ""
    outbox_event_id: str = ""
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = CANONICAL_PROPOSAL_ENVELOPE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CANONICAL_PROPOSAL_ENVELOPE_SCHEMA_VERSION:
            raise ValueError("proposal.envelope_schema_version_mismatch")
        for field_name in (
            "tenant_id",
            "requesting_principal_id",
            "scope_id",
            "process_id",
            "canonical_proposal_id",
            "canonical_action_id",
            "provider_id",
            "provider_model_id",
            "provider_request_id",
            "provider_proposal_id",
            "provider_provenance_hash",
            "connector_id",
            "connector_spec_hash",
            "connector_contract_hash",
            "action_type",
            "target_hash",
            "parameters_hash",
            "intent_fingerprint",
            "idempotency_key_hash",
            "creation_command_id",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"proposal.envelope.{field_name}_required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "target_claim", _mapping(self.target_claim))
        object.__setattr__(self, "parameters_claim", _mapping(self.parameters_claim))
        object.__setattr__(self, "claimed_evidence_handles", _tuple(self.claimed_evidence_handles))
        object.__setattr__(self, "requesting_principal_roles", _tuple(self.requesting_principal_roles))
        identity_facts_hash = str(self.requester_identity_facts_hash or "").strip()
        if identity_facts_hash and not identity_facts_hash.startswith("sha256:"):
            raise ValueError("proposal.envelope.requester_identity_facts_hash_invalid")
        object.__setattr__(self, "requester_identity_facts_hash", identity_facts_hash)
        if self.state != "PROPOSED":
            raise ValueError("proposal.envelope.state_must_be_proposed")
        object.__setattr__(self, "receipt_id", str(self.receipt_id or "").strip())
        object.__setattr__(self, "outbox_event_id", str(self.outbox_event_id or "").strip())

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)

    @property
    def envelope_hash(self) -> str:
        return sha256_payload(self.to_dict())

    def with_updates(self, **updates: Any) -> "CanonicalProposalEnvelopeV1":
        return replace(self, **updates)


__all__ = [
    "ACTION_PROPOSAL_INTAKE_SCHEMA_VERSION",
    "CANONICAL_PROPOSAL_ENVELOPE_SCHEMA_VERSION",
    "CONNECTOR_ACTION_CONTRACT_SNAPSHOT_SCHEMA_VERSION",
    "CanonicalProposalEnvelopeV1",
    "ConnectorActionContractSnapshotV2",
    "candidate_provider_payload_hash_material",
    "compute_provider_payload_hash",
    "decode_untrusted_candidate_json",
    "FORBIDDEN_PROVIDER_FIELD_NAMES",
    "FORBIDDEN_PROVIDER_FIELD_SKELETONS",
    "SECRET_FIELD_MARKERS",
    "SECRET_FIELD_SKELETONS",
    "UntrustedActionProposalCandidateV1",
    "canonical_json",
    "sha256_payload",
]
