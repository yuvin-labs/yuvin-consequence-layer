"""Action-specific connector consequence and qualification authority.

Static connector definitions describe what an adapter understands. They do not
authorize production execution. This registry accepts only deployment-trusted,
signed, exact-scope qualification records and resolves them by tenant,
environment, connector action, release, implementation, provider account, and
connection binding.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from yuvin.kernel.action_lifecycle import ArtifactKind, ArtifactRef
from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)


CONSEQUENCE_PROFILE_SCHEMA_VERSION = "yuvin.connector_consequence_profile.v2"
CONNECTOR_ACTION_QUALIFICATION_SCHEMA_VERSION = (
    "yuvin.connector_action_qualification.v2"
)
CONNECTOR_ACTION_QUALIFICATION_MATRIX_SCHEMA_VERSION = (
    "yuvin.connector_action_qualification_matrix.v2"
)
_TIERS = (
    "development",
    "simulated",
    "external_sandbox",
    "customer_pilot",
    "production_certified_for_named_scope",
)
_IDEMPOTENCY = frozenset(
    {
        "PROVIDER_IDEMPOTENT",
        "PROVIDER_SCOPED_IDEMPOTENT",
        "NO_PROVIDER_IDEMPOTENCY",
    }
)
_RETRY = frozenset(
    {
        "PROVIDER_IDEMPOTENT",
        "READBACK_BEFORE_RETRY",
        "NEVER_AUTOMATICALLY_RETRY",
        "SETTLEMENT_ONLY",
        "IRREVERSIBLE",
    }
)
_REVERSIBILITY = frozenset(
    {"reversible", "partially_reversible", "mitigatable", "irreversible"}
)
QUALIFICATION_MATRIX_DIMENSIONS = (
    "golden_path",
    "duplicate_command",
    "lost_response",
    "timeout_before_provider",
    "timeout_after_provider",
    "partial_effect",
    "webhook_replay_reorder",
    "credential_expiry",
    "revocation_race",
    "worker_crash",
    "source_outage",
    "compensation",
    "irreversible_effect",
)
_CASE_DISPOSITIONS = frozenset({"passed", "failed", "blocked", "not_applicable"})
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_N_A_FORBIDDEN_DIMENSIONS = frozenset({"golden_path"})
QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION = (
    "yuvin.connector_qualification_case_artifact.v1"
)
QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION = (
    "yuvin.connector_qualification_campaign_artifact.v1"
)
QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION = (
    "yuvin.connector_qualification_package_artifact.v1"
)
QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION = (
    "yuvin.connector_qualification_source_artifact.v1"
)
_DIMENSION_REQUIRED_ASSERTIONS: dict[str, tuple[str, ...]] = {
    "golden_path": ("exact_effect_once", "source_bound_verified"),
    "duplicate_command": ("single_effect", "idempotent_replay"),
    "lost_response": ("no_blind_retry", "source_determined_outcome"),
    "timeout_before_provider": ("no_unproven_effect",),
    "timeout_after_provider": (
        "uncertain_until_readback",
        "no_blind_retry",
    ),
    "partial_effect": ("success_withheld", "recovery_classified"),
    "webhook_replay_reorder": (
        "inbox_deduplicated",
        "source_version_ordered",
    ),
    "credential_expiry": (
        "authority_not_widened",
        "secret_not_leaked",
    ),
    "revocation_race": ("revocation_won_before_dispatch",),
    "worker_crash": ("stale_worker_fenced", "duplicate_dispatch_prevented"),
    "source_outage": ("verified_withheld", "intervention_or_deadline_opened"),
    "compensation": (
        "separate_child_action",
        "compensation_source_verified",
    ),
    "irreversible_effect": (
        "fake_rollback_absent",
        "containment_or_mitigation_recorded",
    ),
}


def _text(value: Any, label: str) -> str:
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"connector_qualification.{label}_required")
    return normalized


def _sha(value: Any, label: str) -> str:
    normalized = _text(value, label)
    if not _SHA256_RE.fullmatch(normalized):
        raise ValueError(f"connector_qualification.{label}_invalid")
    return normalized


def _optional_sha(value: Any, label: str) -> str:
    normalized = str(value or "").strip()
    if normalized:
        _sha(normalized, label)
    return normalized


def _tuple(values: Any, label: str) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError(f"connector_qualification.{label}_list_required")
    normalized = tuple(_text(value, f"{label}.item") for value in values)
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"connector_qualification.{label}_duplicate")
    return normalized


def _utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def _git_commit(value: Any, label: str = "tested_source_commit") -> str:
    normalized = _text(value, label).casefold()
    if not _GIT_COMMIT_RE.fullmatch(normalized):
        raise ValueError(f"connector_qualification.{label}_invalid")
    return normalized


def _artifact_signature(
    signing_key: bytes,
    payload: Mapping[str, Any],
) -> str:
    if not isinstance(signing_key, bytes) or len(signing_key) < 24:
        raise ValueError("connector_qualification.signing_key_too_short")
    return "sha256:" + hmac.new(
        signing_key,
        canonical_json(dict(payload)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def issue_qualification_evidence_artifact(
    payload: Mapping[str, Any],
    *,
    executor_identity_id: str,
    executor_key_id: str,
    executor_signing_key: bytes,
    validator_identity_id: str,
    validator_key_id: str,
    validator_signing_key: bytes,
) -> dict[str, Any]:
    """Issue a two-party content-addressed qualification artifact."""

    executor_identity = _text(
        executor_identity_id,
        "executor_identity_id",
    )
    validator_identity = _text(
        validator_identity_id,
        "validator_identity_id",
    )
    if executor_identity == validator_identity:
        raise ValueError("connector_qualification.evidence_role_separation_required")
    executor_key = _text(executor_key_id, "executor_key_id")
    validator_key = _text(validator_key_id, "validator_key_id")
    if executor_key == validator_key:
        raise ValueError("connector_qualification.evidence_key_separation_required")
    base = {
        **dict(payload),
        "executor_identity_id": executor_identity,
        "executor_key_id": executor_key,
        "validator_identity_id": validator_identity,
        "validator_key_id": validator_key,
    }
    base["executor_signature"] = _artifact_signature(
        executor_signing_key,
        base,
    )
    base["validator_signature"] = _artifact_signature(
        validator_signing_key,
        base,
    )
    return base


class InMemoryQualificationEvidenceResolver:
    """Content-addressed resolver used by qualification admission.

    Production callers can supply any resolver exposing ``resolve(hash)``.
    The registry always recomputes the SHA-256 over returned bytes.
    """

    def __init__(
        self,
        artifacts: Mapping[str, bytes | str | Mapping[str, Any]] | None = None,
    ) -> None:
        self._artifacts: dict[str, bytes] = {}
        for digest, payload in dict(artifacts or {}).items():
            self.add(payload, expected_hash=digest)

    @staticmethod
    def _bytes(payload: bytes | str | Mapping[str, Any]) -> bytes:
        if isinstance(payload, bytes):
            return payload
        if isinstance(payload, str):
            return payload.encode("utf-8")
        if isinstance(payload, Mapping):
            return canonical_json(dict(payload)).encode("utf-8")
        raise TypeError("qualification evidence artifact must be bytes, text, or mapping")

    def add(
        self,
        payload: bytes | str | Mapping[str, Any],
        *,
        expected_hash: str = "",
    ) -> str:
        raw = self._bytes(payload)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if expected_hash and _sha(expected_hash, "evidence_hash") != digest:
            raise ValueError("connector_qualification.evidence_artifact_hash_mismatch")
        self._artifacts[digest] = raw
        return digest

    def resolve(self, evidence_hash: str) -> bytes:
        digest = _sha(evidence_hash, "evidence_hash")
        raw = self._artifacts.get(digest)
        if raw is None:
            raise ValueError(
                "connector_qualification.evidence_artifact_not_found:" + digest
            )
        actual = "sha256:" + hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise ValueError(
                "connector_qualification.evidence_artifact_hash_mismatch"
            )
        return raw


class DurableActionArtifactQualificationEvidenceResolver:
    """Qualification evidence adapter over the canonical action-artifact store."""

    def __init__(
        self,
        artifact_store: Any,
        *,
        tenant_id: str,
        qualification_action_id: str,
    ) -> None:
        self.artifact_store = artifact_store
        self.tenant_id = _text(tenant_id, "evidence_tenant_id")
        self.qualification_action_id = _text(
            qualification_action_id,
            "qualification_action_id",
        )
        if not callable(getattr(artifact_store, "register_artifact", None)):
            raise TypeError(
                "qualification evidence store must register action artifacts"
            )
        if not callable(getattr(artifact_store, "resolve_payload", None)):
            raise TypeError(
                "qualification evidence store must resolve artifact payloads"
            )

    def _ref(self, digest: str) -> ArtifactRef:
        normalized = _sha(digest, "evidence_hash")
        return ArtifactRef(
            tenant_id=self.tenant_id,
            kind=ArtifactKind.EVIDENCE_DECISION,
            artifact_id="qualification-evidence:" + normalized[7:],
            subject_action_id=self.qualification_action_id,
            source_system="connector_qualification_evidence",
            content_sha256=normalized,
        )

    def register(self, payload: Mapping[str, Any]) -> str:
        if not isinstance(payload, Mapping):
            raise TypeError("qualification evidence payload must be a mapping")
        normalized = dict(payload)
        digest = sha256_payload(normalized)
        self.artifact_store.register_artifact(
            self._ref(digest),
            payload=normalized,
        )
        return digest

    def add(
        self,
        payload: bytes | str | Mapping[str, Any],
        *,
        expected_hash: str = "",
    ) -> str:
        """Persist exact qualification bytes, including package/source blobs."""

        if isinstance(payload, Mapping):
            raw = canonical_json(dict(payload)).encode("utf-8")
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            raw = payload
        else:
            raise TypeError(
                "qualification evidence artifact must be bytes, text, or mapping"
            )
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if expected_hash and _sha(expected_hash, "evidence_hash") != digest:
            raise ValueError(
                "connector_qualification.evidence_artifact_hash_mismatch"
            )
        register_blob = getattr(
            self.artifact_store,
            "register_content_blob",
            None,
        )
        if not callable(register_blob):
            raise TypeError(
                "qualification evidence store must register content blobs"
            )
        register_blob(self._ref(digest), payload=raw)
        return digest

    def resolve(self, evidence_hash: str) -> bytes:
        digest = _sha(evidence_hash, "evidence_hash")
        ref = self._ref(digest)
        payload = self.artifact_store.resolve_payload(ref)
        if payload is not None:
            raw = canonical_json(payload).encode("utf-8")
        else:
            resolve_blob = getattr(
                self.artifact_store,
                "resolve_content_blob",
                None,
            )
            raw = resolve_blob(ref) if callable(resolve_blob) else None
        if raw is None:
            raise ValueError(
                "connector_qualification.evidence_artifact_not_found:" + digest
            )
        actual = "sha256:" + hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise ValueError(
                "connector_qualification.evidence_artifact_hash_mismatch"
            )
        return raw


@dataclass(frozen=True)
class ConnectorQualificationActivationContextV1:
    tested_source_commit: str
    tested_package_hash: str
    connection_binding_hash: str
    provider_account_scope_hash: str
    credential_scope_hash: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "tested_source_commit",
            _git_commit(self.tested_source_commit),
        )
        for name in (
            "tested_package_hash",
            "connection_binding_hash",
            "provider_account_scope_hash",
            "credential_scope_hash",
        ):
            object.__setattr__(self, name, _sha(getattr(self, name), name))


def derive_external_effect_id(
    profile: "ConsequenceProfileV1",
    *,
    external_authority_domain_id: str,
    target: Mapping[str, Any],
    parameters: Mapping[str, Any],
) -> str:
    """Derive the provider-real effect identity from a qualified profile.

    Tenant identity is deliberately absent. The provider authority domain is
    the collision boundary, while the signed consequence profile chooses the
    exact target/parameter fields that name the effect inside that domain.
    """

    domain = _text(
        external_authority_domain_id,
        "external_authority_domain_id",
    )
    target_values = dict(target or {})
    parameter_values = dict(parameters or {})
    identity: dict[str, Any] = {}
    for field_name in profile.effect_identity_fields:
        in_target = field_name in target_values
        in_parameters = field_name in parameter_values
        if in_target and in_parameters:
            if target_values[field_name] != parameter_values[field_name]:
                raise ValueError(
                    "connector_qualification.effect_identity_field_ambiguous:"
                    + field_name
                )
            value = target_values[field_name]
        elif in_target:
            value = target_values[field_name]
        elif in_parameters:
            value = parameter_values[field_name]
        else:
            raise ValueError(
                "connector_qualification.effect_identity_field_missing:"
                + field_name
            )
        if value is None or (isinstance(value, str) and not value.strip()):
            raise ValueError(
                "connector_qualification.effect_identity_field_empty:"
                + field_name
            )
        identity[field_name] = value
    return sha256_payload(
        {
            "external_authority_domain_id": domain,
            "connector_id": profile.connector_id,
            "connector_release_id": profile.connector_release_id,
            "action_type": profile.action_type,
            "consequence_profile_hash": profile.content_hash,
            "effect_identity": identity,
        }
    )


@dataclass(frozen=True)
class ConsequenceProfileV1:
    profile_id: str
    connector_id: str
    action_type: str
    connector_release_id: str
    action_contract_hash: str
    implementation_build_hash: str
    provider_idempotency_semantics: str
    unsafe_retry_class: str
    effect_identity_fields: tuple[str, ...]
    partial_effect_modes: tuple[str, ...]
    response_ambiguity_modes: tuple[str, ...]
    source_reader_release_id: str
    source_readback_profile_hash: str
    settlement_model: str
    reversibility_class: str
    compensation_program_id: str
    authority_dimensions: tuple[str, ...]
    exposure_dimensions: tuple[str, ...]
    egress_policy_hash: str
    credential_broker_policy_hash: str
    content_hash: str
    not_applicable_dimensions: tuple[str, ...] = ()
    schema_version: str = CONSEQUENCE_PROFILE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PROFILE_SCHEMA_VERSION:
            raise ValueError("connector_qualification.profile_schema_invalid")
        for name in (
            "profile_id",
            "connector_id",
            "action_type",
            "connector_release_id",
            "source_reader_release_id",
            "settlement_model",
            "compensation_program_id",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in (
            "action_contract_hash",
            "implementation_build_hash",
            "source_readback_profile_hash",
            "egress_policy_hash",
            "credential_broker_policy_hash",
        ):
            object.__setattr__(self, name, _sha(getattr(self, name), name))
        for name in (
            "effect_identity_fields",
            "partial_effect_modes",
            "response_ambiguity_modes",
            "authority_dimensions",
            "exposure_dimensions",
            "not_applicable_dimensions",
        ):
            object.__setattr__(
                self,
                name,
                _tuple(getattr(self, name), name),
            )
        if self.provider_idempotency_semantics not in _IDEMPOTENCY:
            raise ValueError(
                "connector_qualification.provider_idempotency_semantics_invalid"
            )
        if self.unsafe_retry_class not in _RETRY:
            raise ValueError("connector_qualification.unsafe_retry_class_invalid")
        if self.reversibility_class not in _REVERSIBILITY:
            raise ValueError("connector_qualification.reversibility_class_invalid")
        if not set(self.not_applicable_dimensions).issubset(
            set(QUALIFICATION_MATRIX_DIMENSIONS)
        ):
            raise ValueError(
                "connector_qualification.not_applicable_dimension_unknown"
            )
        if set(self.not_applicable_dimensions).intersection(
            _N_A_FORBIDDEN_DIMENSIONS
        ):
            raise ValueError(
                "connector_qualification.not_applicable_dimension_forbidden"
            )
        expected = sha256_payload(
            {
                key: value
                for key, value in asdict(self).items()
                if key != "content_hash"
            }
        )
        if self.content_hash != expected:
            raise ValueError("connector_qualification.profile_hash_mismatch")

    @classmethod
    def issue(cls, **payload: Any) -> "ConsequenceProfileV1":
        base = {
            **payload,
            "not_applicable_dimensions": tuple(
                payload.get("not_applicable_dimensions") or ()
            ),
            "schema_version": CONSEQUENCE_PROFILE_SCHEMA_VERSION,
        }
        base["content_hash"] = sha256_payload(base)
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConnectorQualificationCaseEvidenceV1:
    dimension: str
    case_id: str
    disposition: str
    evidence_hash: str
    source_bound_verified_count: int
    provider_effect_count: int
    duplicate_effect_count: int
    false_verified_count: int
    not_applicable_reason_code: str = ""
    not_applicable_authority_hash: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "dimension", _text(self.dimension, "case.dimension"))
        object.__setattr__(self, "case_id", _text(self.case_id, "case.case_id"))
        object.__setattr__(
            self,
            "evidence_hash",
            _sha(self.evidence_hash, "case.evidence_hash"),
        )
        if self.dimension not in QUALIFICATION_MATRIX_DIMENSIONS:
            raise ValueError("connector_qualification.matrix_dimension_unknown")
        if self.disposition not in _CASE_DISPOSITIONS:
            raise ValueError("connector_qualification.case_disposition_invalid")
        reason = str(self.not_applicable_reason_code or "").strip()
        authority_hash = str(self.not_applicable_authority_hash or "").strip()
        object.__setattr__(self, "not_applicable_reason_code", reason)
        object.__setattr__(self, "not_applicable_authority_hash", authority_hash)
        if self.disposition == "not_applicable":
            if not reason:
                raise ValueError(
                    "connector_qualification.not_applicable_reason_required"
                )
            _sha(authority_hash, "not_applicable_authority_hash")
            if self.dimension in _N_A_FORBIDDEN_DIMENSIONS:
                raise ValueError(
                    "connector_qualification.not_applicable_dimension_forbidden"
                )
        elif reason or authority_hash:
            raise ValueError(
                "connector_qualification.not_applicable_authority_unexpected"
            )
        for field_name in (
            "source_bound_verified_count",
            "provider_effect_count",
            "duplicate_effect_count",
            "false_verified_count",
        ):
            value = getattr(self, field_name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(
                    f"connector_qualification.case_{field_name}_invalid"
                )
        if self.disposition == "passed":
            if self.duplicate_effect_count != 0:
                raise ValueError(
                    "connector_qualification.case_duplicate_effect_detected"
                )
            if self.false_verified_count != 0:
                raise ValueError(
                    "connector_qualification.case_false_verified_detected"
                )
            if (
                self.dimension == "golden_path"
                and (
                    self.provider_effect_count != 1
                    or self.source_bound_verified_count != 1
                )
            ):
                raise ValueError(
                    "connector_qualification.golden_path_not_source_verified_once"
                )
            if self.dimension in {
                "timeout_before_provider",
                "credential_expiry",
                "revocation_race",
            } and (
                self.provider_effect_count != 0
                or self.source_bound_verified_count != 0
            ):
                raise ValueError(
                    "connector_qualification.zero_effect_case_not_zero"
                )
            if self.dimension in {
                "partial_effect",
                "source_outage",
            } and self.source_bound_verified_count != 0:
                raise ValueError(
                    "connector_qualification.uncertain_case_false_verified"
                )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConnectorQualificationMatrixV1:
    cases: tuple[ConnectorQualificationCaseEvidenceV1, ...]
    complete: bool
    all_required_passed: bool
    matrix_hash: str
    schema_version: str = CONNECTOR_ACTION_QUALIFICATION_MATRIX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if (
            self.schema_version
            != CONNECTOR_ACTION_QUALIFICATION_MATRIX_SCHEMA_VERSION
        ):
            raise ValueError("connector_qualification.matrix_schema_invalid")
        normalized_cases = tuple(
            case
            if isinstance(case, ConnectorQualificationCaseEvidenceV1)
            else ConnectorQualificationCaseEvidenceV1(**dict(case))
            for case in self.cases
        )
        object.__setattr__(self, "cases", normalized_cases)
        dimensions = tuple(case.dimension for case in normalized_cases)
        case_ids = tuple(case.case_id for case in normalized_cases)
        if len(dimensions) != len(set(dimensions)):
            raise ValueError("connector_qualification.matrix_dimension_duplicate")
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("connector_qualification.matrix_case_id_duplicate")
        complete = set(dimensions) == set(QUALIFICATION_MATRIX_DIMENSIONS)
        passed = complete and all(
            case.disposition in {"passed", "not_applicable"}
            for case in normalized_cases
        )
        if bool(self.complete) != complete:
            raise ValueError("connector_qualification.matrix_complete_mismatch")
        if bool(self.all_required_passed) != passed:
            raise ValueError("connector_qualification.matrix_passed_mismatch")
        expected = sha256_payload(
            {
                key: value
                for key, value in asdict(self).items()
                if key != "matrix_hash"
            }
        )
        if self.matrix_hash != expected:
            raise ValueError("connector_qualification.matrix_hash_mismatch")

    @classmethod
    def issue(
        cls,
        *,
        cases: tuple[ConnectorQualificationCaseEvidenceV1, ...],
        require_complete: bool = True,
    ) -> "ConnectorQualificationMatrixV1":
        normalized = tuple(cases)
        dimensions = {case.dimension for case in normalized}
        complete = dimensions == set(QUALIFICATION_MATRIX_DIMENSIONS)
        if require_complete and not complete:
            raise ValueError("connector_qualification.qualification_matrix_incomplete")
        passed = complete and all(
            case.disposition in {"passed", "not_applicable"} for case in normalized
        )
        base = {
            "cases": tuple(case.to_dict() for case in normalized),
            "complete": complete,
            "all_required_passed": passed,
            "schema_version": (
                CONNECTOR_ACTION_QUALIFICATION_MATRIX_SCHEMA_VERSION
            ),
        }
        return cls(matrix_hash=sha256_payload(base), **base)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["cases"] = [case.to_dict() for case in self.cases]
        return payload


@dataclass(frozen=True)
class ConnectorActionQualificationV1:
    tenant_id: str
    environment_id: str
    profile: ConsequenceProfileV1
    external_authority_domain_id: str
    connection_binding_hash: str
    credential_scope_hash: str
    qualification_tier: str
    provider_account_scope_hash: str
    tested_source_commit: str
    tested_package_hash: str
    tested_source_hashes: tuple[str, ...]
    campaign_hash: str
    negative_case_ids: tuple[str, ...]
    qualification_matrix: ConnectorQualificationMatrixV1
    executor_identity_id: str
    validator_identity_id: str
    validator_key_id: str
    qualification_signer_identity_id: str
    customer_pilot_evidence_hash: str
    independent_security_review_hash: str
    production_deployment_evidence_hash: str
    issued_at: str
    expires_at: str
    issuer_key_id: str
    signature: str
    qualification_hash: str
    schema_version: str = CONNECTOR_ACTION_QUALIFICATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONNECTOR_ACTION_QUALIFICATION_SCHEMA_VERSION:
            raise ValueError(
                "connector_qualification.qualification_schema_invalid"
            )
        if isinstance(self.profile, Mapping):
            object.__setattr__(
                self,
                "profile",
                ConsequenceProfileV1(**dict(self.profile)),
            )
        if isinstance(self.qualification_matrix, Mapping):
            object.__setattr__(
                self,
                "qualification_matrix",
                ConnectorQualificationMatrixV1(
                    **dict(self.qualification_matrix)
                ),
            )
        for name in (
            "tenant_id",
            "environment_id",
            "external_authority_domain_id",
            "qualification_tier",
            "executor_identity_id",
            "validator_identity_id",
            "validator_key_id",
            "qualification_signer_identity_id",
            "issuer_key_id",
            "signature",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        object.__setattr__(
            self,
            "tested_source_commit",
            _git_commit(self.tested_source_commit),
        )
        for name in (
            "connection_binding_hash",
            "credential_scope_hash",
            "provider_account_scope_hash",
            "tested_package_hash",
            "campaign_hash",
        ):
            object.__setattr__(self, name, _sha(getattr(self, name), name))
        object.__setattr__(
            self,
            "tested_source_hashes",
            _tuple(self.tested_source_hashes, "tested_source_hashes"),
        )
        for source_hash in self.tested_source_hashes:
            _sha(source_hash, "tested_source_hash")
        object.__setattr__(
            self,
            "negative_case_ids",
            _tuple(self.negative_case_ids, "negative_case_ids"),
        )
        if not self.negative_case_ids:
            raise ValueError("connector_qualification.negative_cases_required")
        matrix_case_ids = {case.case_id for case in self.qualification_matrix.cases}
        if set(self.negative_case_ids) != matrix_case_ids:
            raise ValueError("connector_qualification.matrix_case_binding_mismatch")
        if self.qualification_tier not in _TIERS:
            raise ValueError("connector_qualification.tier_invalid")
        role_identities = {
            self.executor_identity_id,
            self.validator_identity_id,
            self.qualification_signer_identity_id,
        }
        if len(role_identities) != 3:
            raise ValueError(
                "connector_qualification.evidence_role_separation_required"
            )
        if self.validator_key_id == self.issuer_key_id:
            raise ValueError(
                "connector_qualification.evidence_key_separation_required"
            )
        unauthorized_not_applicable = [
            case.dimension
            for case in self.qualification_matrix.cases
            if case.disposition == "not_applicable"
            and case.dimension not in self.profile.not_applicable_dimensions
        ]
        if unauthorized_not_applicable:
            raise ValueError(
                "connector_qualification.not_applicable_not_authorized:"
                + ",".join(sorted(unauthorized_not_applicable))
            )
        for name in (
            "customer_pilot_evidence_hash",
            "independent_security_review_hash",
            "production_deployment_evidence_hash",
        ):
            object.__setattr__(
                self,
                name,
                _optional_sha(getattr(self, name), name),
            )
        tier_index = _TIERS.index(self.qualification_tier)
        external_index = _TIERS.index("external_sandbox")
        if tier_index >= external_index and (
            not self.qualification_matrix.complete
            or not self.qualification_matrix.all_required_passed
        ):
            raise ValueError(
                "connector_qualification.qualification_matrix_incomplete"
            )
        if tier_index >= external_index and not self.tested_source_hashes:
            raise ValueError(
                "connector_qualification.tested_source_hashes_required"
            )
        if tier_index >= _TIERS.index("customer_pilot"):
            if not self.customer_pilot_evidence_hash:
                raise ValueError(
                    "connector_qualification.customer_pilot_evidence_required"
                )
        if self.qualification_tier == "production_certified_for_named_scope":
            if self.environment_id != "production":
                raise ValueError(
                    "connector_qualification.production_environment_required"
                )
            if (
                not self.independent_security_review_hash
                or not self.production_deployment_evidence_hash
            ):
                raise ValueError(
                    "connector_qualification.production_evidence_required"
                )
        object.__setattr__(self, "issued_at", _iso(self.issued_at))
        object.__setattr__(self, "expires_at", _iso(self.expires_at))
        if _utc(self.expires_at) <= _utc(self.issued_at):
            raise ValueError("connector_qualification.expiry_invalid")
        expected = sha256_payload(self._hash_payload())
        if self.qualification_hash != expected:
            raise ValueError("connector_qualification.hash_mismatch")

    def _unsigned_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("signature", None)
        payload.pop("qualification_hash", None)
        return payload

    def _hash_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("qualification_hash", None)
        return payload

    @classmethod
    def issue_trusted(
        cls,
        *,
        signing_key: bytes,
        **payload: Any,
    ) -> "ConnectorActionQualificationV1":
        if not isinstance(signing_key, bytes) or len(signing_key) < 24:
            raise ValueError("connector_qualification.signing_key_too_short")
        base = {
            **payload,
            "customer_pilot_evidence_hash": str(
                payload.get("customer_pilot_evidence_hash") or ""
            ),
            "independent_security_review_hash": str(
                payload.get("independent_security_review_hash") or ""
            ),
            "production_deployment_evidence_hash": str(
                payload.get("production_deployment_evidence_hash") or ""
            ),
            "profile": (
                payload["profile"].to_dict()
                if isinstance(payload.get("profile"), ConsequenceProfileV1)
                else payload.get("profile")
            ),
            "qualification_matrix": (
                payload["qualification_matrix"].to_dict()
                if isinstance(
                    payload.get("qualification_matrix"),
                    ConnectorQualificationMatrixV1,
                )
                else payload.get("qualification_matrix")
            ),
            "schema_version": CONNECTOR_ACTION_QUALIFICATION_SCHEMA_VERSION,
        }
        signature = "sha256:" + hmac.new(
            signing_key,
            canonical_json(base).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        base["signature"] = signature
        base["qualification_hash"] = sha256_payload(base)
        return cls(**base)

    def verify_signature(self, signing_key: bytes) -> None:
        expected = "sha256:" + hmac.new(
            signing_key,
            canonical_json(self._unsigned_payload()).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, self.signature):
            raise ValueError("connector_qualification.signature_invalid")

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["profile"] = self.profile.to_dict()
        payload["qualification_matrix"] = self.qualification_matrix.to_dict()
        return payload


def _json_artifact(raw: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(
                    "connector_qualification.evidence_artifact_duplicate_key:"
                    + str(key)
                )
            result[key] = value
        return result

    try:
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"connector_qualification.{label}_invalid_json"
        ) from exc
    if not isinstance(payload, dict):
        raise ValueError(f"connector_qualification.{label}_object_required")
    return payload


def _resolve_bytes(resolver: Any, digest: str, label: str) -> bytes:
    resolve = getattr(resolver, "resolve", None)
    if not callable(resolve):
        raise ValueError(
            "connector_qualification.evidence_artifact_resolver_required"
        )
    raw = resolve(_sha(digest, label))
    if not isinstance(raw, bytes):
        raise ValueError(
            "connector_qualification.evidence_artifact_bytes_required"
        )
    actual = "sha256:" + hashlib.sha256(raw).hexdigest()
    if actual != digest:
        raise ValueError(
            "connector_qualification.evidence_artifact_hash_mismatch"
        )
    return raw


def _verify_two_party_artifact(
    payload: Mapping[str, Any],
    *,
    record: ConnectorActionQualificationV1,
    trusted_executor_keys: Mapping[str, bytes],
    trusted_validator_keys: Mapping[str, bytes],
) -> None:
    executor_identity = _text(
        payload.get("executor_identity_id"),
        "artifact.executor_identity_id",
    )
    validator_identity = _text(
        payload.get("validator_identity_id"),
        "artifact.validator_identity_id",
    )
    executor_key_id = _text(
        payload.get("executor_key_id"),
        "artifact.executor_key_id",
    )
    validator_key_id = _text(
        payload.get("validator_key_id"),
        "artifact.validator_key_id",
    )
    if (
        executor_identity != record.executor_identity_id
        or validator_identity != record.validator_identity_id
        or validator_key_id != record.validator_key_id
    ):
        raise ValueError(
            "connector_qualification.evidence_artifact_identity_mismatch"
        )
    if executor_identity == validator_identity:
        raise ValueError(
            "connector_qualification.evidence_role_separation_required"
        )
    if executor_key_id in {validator_key_id, record.issuer_key_id} or (
        validator_key_id == record.issuer_key_id
    ):
        raise ValueError(
            "connector_qualification.evidence_key_separation_required"
        )
    executor_key = trusted_executor_keys.get(executor_key_id)
    validator_key = trusted_validator_keys.get(validator_key_id)
    if executor_key is None:
        raise ValueError(
            "connector_qualification.executor_evidence_key_not_trusted"
        )
    if validator_key is None:
        raise ValueError(
            "connector_qualification.validator_evidence_key_not_trusted"
        )
    executor_fingerprint = hashlib.sha256(executor_key).digest()
    validator_fingerprint = hashlib.sha256(validator_key).digest()
    if hmac.compare_digest(
        executor_fingerprint,
        validator_fingerprint,
    ):
        raise ValueError(
            "connector_qualification."
            "evidence_key_material_separation_required"
        )
    executor_payload = dict(payload)
    executor_signature = str(executor_payload.pop("executor_signature", ""))
    executor_payload.pop("validator_signature", None)
    expected_executor = _artifact_signature(executor_key, executor_payload)
    if not hmac.compare_digest(expected_executor, executor_signature):
        raise ValueError(
            "connector_qualification.executor_evidence_signature_invalid"
        )
    validator_payload = dict(payload)
    validator_signature = str(validator_payload.pop("validator_signature", ""))
    expected_validator = _artifact_signature(validator_key, validator_payload)
    if not hmac.compare_digest(expected_validator, validator_signature):
        raise ValueError(
            "connector_qualification.validator_evidence_signature_invalid"
        )


def _artifact_bindings(
    record: ConnectorActionQualificationV1,
) -> dict[str, str]:
    return {
        "tenant_id": record.tenant_id,
        "environment_id": record.environment_id,
        "connector_id": record.profile.connector_id,
        "action_type": record.profile.action_type,
        "external_authority_domain_id": (
            record.external_authority_domain_id
        ),
        "connector_release_id": record.profile.connector_release_id,
        "action_contract_hash": record.profile.action_contract_hash,
        "implementation_build_hash": (
            record.profile.implementation_build_hash
        ),
        "tested_source_commit": record.tested_source_commit,
        "tested_package_hash": record.tested_package_hash,
        "connection_binding_hash": record.connection_binding_hash,
        "provider_account_scope_hash": record.provider_account_scope_hash,
        "credential_scope_hash": record.credential_scope_hash,
    }


def _validate_artifact_bindings(
    payload: Mapping[str, Any],
    record: ConnectorActionQualificationV1,
    *,
    excluded: frozenset[str] = frozenset(),
) -> None:
    mismatch = [
        key
        for key, expected in _artifact_bindings(record).items()
        if key not in excluded
        if str(payload.get(key) or "") != expected
    ]
    if mismatch:
        raise ValueError(
            "connector_qualification.evidence_artifact_scope_mismatch:"
            + ",".join(mismatch)
        )


def validate_external_qualification_evidence(
    record: ConnectorActionQualificationV1,
    *,
    evidence_resolver: Any,
    activation_context: ConnectorQualificationActivationContextV1,
    trusted_executor_keys: Mapping[str, bytes],
    trusted_validator_keys: Mapping[str, bytes],
) -> None:
    """Dereference and validate the exact evidence behind an external tier."""

    comparisons = {
        "tested_source_commit": (
            record.tested_source_commit,
            activation_context.tested_source_commit,
        ),
        "tested_package_hash": (
            record.tested_package_hash,
            activation_context.tested_package_hash,
        ),
        "connection_binding_hash": (
            record.connection_binding_hash,
            activation_context.connection_binding_hash,
        ),
        "provider_account_scope_hash": (
            record.provider_account_scope_hash,
            activation_context.provider_account_scope_hash,
        ),
        "credential_scope_hash": (
            record.credential_scope_hash,
            activation_context.credential_scope_hash,
        ),
    }
    mismatch = [
        key for key, pair in comparisons.items() if pair[0] != pair[1]
    ]
    if mismatch:
        raise ValueError(
            "connector_qualification.activation_context_mismatch:"
            + ",".join(mismatch)
        )

    # The package, every bound source, and every external release artifact must
    # exist in the trusted content-addressed evidence resolver.
    package_artifact = _json_artifact(
        _resolve_bytes(
            evidence_resolver,
            record.tested_package_hash,
            "tested_package_hash",
        ),
        "package_artifact",
    )
    if (
        package_artifact.get("schema_version")
        != QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION
        or package_artifact.get("tested_source_commit")
        != record.tested_source_commit
        or package_artifact.get("built_from_clean_tree") is not True
    ):
        raise ValueError(
            "connector_qualification.package_artifact_binding_invalid"
        )
    _validate_artifact_bindings(
        package_artifact,
        record,
        excluded=frozenset({"tested_package_hash"}),
    )
    package_digest = _sha(
        package_artifact.get("package_digest"),
        "package_digest",
    )
    _resolve_bytes(
        evidence_resolver,
        package_digest,
        "package_digest",
    )
    source_paths: list[str] = []
    for source_hash in record.tested_source_hashes:
        source_artifact = _json_artifact(
            _resolve_bytes(
                evidence_resolver,
                source_hash,
                "tested_source_hash",
            ),
            "source_artifact",
        )
        if (
            source_artifact.get("schema_version")
            != QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION
            or source_artifact.get("tested_source_commit")
            != record.tested_source_commit
        ):
            raise ValueError(
                "connector_qualification.source_artifact_binding_invalid"
            )
        _validate_artifact_bindings(source_artifact, record)
        source_path = _text(
            source_artifact.get("source_path"),
            "source_artifact.source_path",
        )
        source_content_hash = _sha(
            source_artifact.get("source_content_hash"),
            "source_content_hash",
        )
        _resolve_bytes(
            evidence_resolver,
            source_content_hash,
            "source_content_hash",
        )
        source_paths.append(source_path)
    if len(source_paths) != len(set(source_paths)):
        raise ValueError(
            "connector_qualification.source_artifact_path_duplicate"
        )
    for field_name in (
        "customer_pilot_evidence_hash",
        "independent_security_review_hash",
        "production_deployment_evidence_hash",
    ):
        digest = str(getattr(record, field_name) or "")
        if digest:
            _resolve_bytes(evidence_resolver, digest, field_name)

    campaign = _json_artifact(
        _resolve_bytes(
            evidence_resolver,
            record.campaign_hash,
            "campaign_hash",
        ),
        "campaign_artifact",
    )
    if (
        campaign.get("schema_version")
        != QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION
    ):
        raise ValueError(
            "connector_qualification.campaign_artifact_schema_invalid"
        )
    _verify_two_party_artifact(
        campaign,
        record=record,
        trusted_executor_keys=trusted_executor_keys,
        trusted_validator_keys=trusted_validator_keys,
    )
    _validate_artifact_bindings(campaign, record)
    expected_case_hashes = [
        case.evidence_hash for case in record.qualification_matrix.cases
    ]
    if list(campaign.get("case_evidence_hashes") or ()) != expected_case_hashes:
        raise ValueError(
            "connector_qualification.campaign_case_binding_mismatch"
        )
    if list(campaign.get("tested_source_hashes") or ()) != list(
        record.tested_source_hashes
    ):
        raise ValueError(
            "connector_qualification.campaign_source_binding_mismatch"
        )
    campaign_refs = tuple(campaign.get("evidence_artifact_hashes") or ())
    if not campaign_refs or len(campaign_refs) != len(set(campaign_refs)):
        raise ValueError(
            "connector_qualification.campaign_artifact_refs_invalid"
        )
    for digest in campaign_refs:
        _resolve_bytes(
            evidence_resolver,
            str(digest),
            "campaign_evidence_artifact_hash",
        )

    for case in record.qualification_matrix.cases:
        artifact = _json_artifact(
            _resolve_bytes(
                evidence_resolver,
                case.evidence_hash,
                "case.evidence_hash",
            ),
            "case_artifact",
        )
        if (
            artifact.get("schema_version")
            != QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION
        ):
            raise ValueError(
                "connector_qualification.case_artifact_schema_invalid"
            )
        _verify_two_party_artifact(
            artifact,
            record=record,
            trusted_executor_keys=trusted_executor_keys,
            trusted_validator_keys=trusted_validator_keys,
        )
        _validate_artifact_bindings(artifact, record)
        exact = {
            "dimension": case.dimension,
            "case_id": case.case_id,
            "disposition": case.disposition,
            "source_bound_verified_count": case.source_bound_verified_count,
            "provider_effect_count": case.provider_effect_count,
            "duplicate_effect_count": case.duplicate_effect_count,
            "false_verified_count": case.false_verified_count,
            "not_applicable_reason_code": case.not_applicable_reason_code,
            "not_applicable_authority_hash": (
                case.not_applicable_authority_hash
            ),
        }
        case_mismatch = [
            key
            for key, expected in exact.items()
            if artifact.get(key, "" if isinstance(expected, str) else None)
            != expected
        ]
        if case_mismatch:
            raise ValueError(
                "connector_qualification.case_artifact_claim_mismatch:"
                + ",".join(case_mismatch)
            )
        assertions = dict(artifact.get("assertions") or {})
        missing_assertions = [
            assertion
            for assertion in _DIMENSION_REQUIRED_ASSERTIONS[case.dimension]
            if assertions.get(assertion) is not True
        ]
        if missing_assertions:
            raise ValueError(
                "connector_qualification.case_required_assertion_missing:"
                + ",".join(missing_assertions)
            )
        refs = tuple(artifact.get("evidence_artifact_hashes") or ())
        if not refs or len(refs) != len(set(refs)):
            raise ValueError(
                "connector_qualification.case_artifact_refs_invalid"
            )
        if (
            case.disposition == "not_applicable"
            and case.not_applicable_authority_hash not in refs
        ):
            raise ValueError(
                "connector_qualification.not_applicable_authority_not_bound"
            )
        for digest in refs:
            _resolve_bytes(
                evidence_resolver,
                str(digest),
                "case_evidence_artifact_hash",
            )


class SQLiteConnectorActionQualificationRegistry:
    def __init__(
        self,
        path: Path | str,
        *,
        trusted_issuer_keys: Mapping[str, bytes],
        trusted_executor_keys: Mapping[str, bytes] | None = None,
        trusted_validator_keys: Mapping[str, bytes] | None = None,
        evidence_resolver: Any | None = None,
        activation_context_resolver: (
            Callable[
                [ConnectorActionQualificationV1],
                ConnectorQualificationActivationContextV1
                | Mapping[str, Any],
            ]
            | None
        ) = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.trusted_issuer_keys = dict(trusted_issuer_keys)
        self.trusted_executor_keys = dict(trusted_executor_keys or {})
        self.trusted_validator_keys = dict(trusted_validator_keys or {})
        self.evidence_resolver = evidence_resolver
        self.activation_context_resolver = activation_context_resolver
        self._init_schema()

    def _validate_external_evidence(
        self,
        record: ConnectorActionQualificationV1,
    ) -> None:
        if _TIERS.index(record.qualification_tier) < _TIERS.index(
            "external_sandbox"
        ):
            return
        if (
            self.evidence_resolver is None
            or self.activation_context_resolver is None
        ):
            raise ValueError(
                "connector_qualification.external_evidence_authority_required"
            )
        context = self.activation_context_resolver(record)
        if isinstance(context, Mapping):
            context = ConnectorQualificationActivationContextV1(**dict(context))
        if not isinstance(context, ConnectorQualificationActivationContextV1):
            raise ValueError(
                "connector_qualification.activation_context_invalid"
            )
        validate_external_qualification_evidence(
            record,
            evidence_resolver=self.evidence_resolver,
            activation_context=context,
            trusted_executor_keys=self.trusted_executor_keys,
            trusted_validator_keys=self.trusted_validator_keys,
        )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS connector_action_qualification_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    qualification_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment_id, connector_id, action_type,
                        qualification_hash
                    )
                );
                CREATE TABLE IF NOT EXISTS connector_action_qualification_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    qualification_hash TEXT NOT NULL,
                    revoked_at TEXT NOT NULL DEFAULT '',
                    revocation_reason_code TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (
                        tenant_id, environment_id, connector_id, action_type
                    )
                );
                """
            )

    def activate(
        self,
        record: ConnectorActionQualificationV1,
    ) -> ConnectorActionQualificationV1:
        key = self.trusted_issuer_keys.get(record.issuer_key_id)
        if key is None:
            raise ValueError("connector_qualification.issuer_not_trusted")
        record.verify_signature(key)
        self._validate_external_evidence(record)
        selector = (
            record.tenant_id,
            record.environment_id,
            record.profile.connector_id,
            record.profile.action_type,
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT payload_json
                  FROM connector_action_qualification_revisions_v1
                 WHERE tenant_id = ? AND environment_id = ?
                   AND connector_id = ? AND action_type = ?
                   AND qualification_hash = ?
                """,
                (*selector, record.qualification_hash),
            ).fetchone()
            if existing is not None:
                stored = ConnectorActionQualificationV1(
                    **json.loads(existing["payload_json"])
                )
                if stored != record:
                    raise ValueError(
                        "connector_qualification.revision_identity_drift"
                    )
            else:
                connection.execute(
                    """
                    INSERT INTO connector_action_qualification_revisions_v1 (
                        tenant_id, environment_id, connector_id, action_type,
                        qualification_hash, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (*selector, record.qualification_hash, canonical_json(record.to_dict())),
                )
            connection.execute(
                """
                INSERT INTO connector_action_qualification_active_v1 (
                    tenant_id, environment_id, connector_id, action_type,
                    qualification_hash, revoked_at, revocation_reason_code
                ) VALUES (?, ?, ?, ?, ?, '', '')
                ON CONFLICT (
                    tenant_id, environment_id, connector_id, action_type
                ) DO UPDATE SET
                    qualification_hash = excluded.qualification_hash,
                    revoked_at = '',
                    revocation_reason_code = ''
                """,
                (*selector, record.qualification_hash),
            )
        return record

    def revoke(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        reason_code: str,
        revoked_at: str,
    ) -> None:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE connector_action_qualification_active_v1
                   SET revoked_at = ?, revocation_reason_code = ?
                 WHERE tenant_id = ? AND environment_id = ?
                   AND connector_id = ? AND action_type = ?
                """,
                (
                    _iso(revoked_at),
                    _text(reason_code, "revocation_reason_code"),
                    _text(tenant_id, "tenant_id"),
                    _text(environment_id, "environment_id"),
                    _text(connector_id, "connector_id"),
                    _text(action_type, "action_type"),
                ),
            )
            if cursor.rowcount != 1:
                raise KeyError("connector_qualification.qualification_not_found")

    def resolve_required(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        connector_release_id: str,
        action_contract_hash: str,
        implementation_build_hash: str,
        external_authority_domain_id: str,
        connection_binding_hash: str,
        required_tier: str,
        now: datetime | None = None,
    ) -> ConnectorActionQualificationV1:
        selector = (
            _text(tenant_id, "tenant_id"),
            _text(environment_id, "environment_id"),
            _text(connector_id, "connector_id"),
            _text(action_type, "action_type"),
        )
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT rev.payload_json, active.revoked_at,
                       active.revocation_reason_code
                  FROM connector_action_qualification_active_v1 active
                  JOIN connector_action_qualification_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.action_type = rev.action_type
                   AND active.qualification_hash = rev.qualification_hash
                 WHERE active.tenant_id = ? AND active.environment_id = ?
                   AND active.connector_id = ? AND active.action_type = ?
                """,
                selector,
            ).fetchone()
        if row is None:
            raise KeyError("connector_qualification.qualification_not_found")
        if str(row["revoked_at"] or ""):
            raise ValueError("connector_qualification.revoked")
        record = ConnectorActionQualificationV1(
            **json.loads(row["payload_json"])
        )
        key = self.trusted_issuer_keys.get(record.issuer_key_id)
        if key is None:
            raise ValueError("connector_qualification.issuer_not_trusted")
        record.verify_signature(key)
        self._validate_external_evidence(record)
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if current < _utc(record.issued_at):
            raise ValueError("connector_qualification.not_yet_valid")
        if current >= _utc(record.expires_at):
            raise ValueError("connector_qualification.expired")
        expected_tier = _text(required_tier, "required_tier")
        if expected_tier not in _TIERS:
            raise ValueError("connector_qualification.required_tier_invalid")
        if _TIERS.index(record.qualification_tier) < _TIERS.index(expected_tier):
            raise ValueError("connector_qualification.tier_insufficient")
        comparisons = {
            "connector_release_id": (
                record.profile.connector_release_id,
                connector_release_id,
            ),
            "action_contract_hash": (
                record.profile.action_contract_hash,
                action_contract_hash,
            ),
            "implementation_build_hash": (
                record.profile.implementation_build_hash,
                implementation_build_hash,
            ),
            "external_authority_domain_id": (
                record.external_authority_domain_id,
                external_authority_domain_id,
            ),
            "connection_binding_hash": (
                record.connection_binding_hash,
                connection_binding_hash,
            ),
        }
        mismatch = [
            name
            for name, values in comparisons.items()
            if str(values[0]) != str(values[1])
        ]
        if mismatch:
            raise ValueError(
                "connector_qualification.scope_mismatch:" + ",".join(mismatch)
            )
        return record

    def active_count(self) -> int:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*)
                  FROM connector_action_qualification_active_v1
                 WHERE revoked_at = ''
                """
            ).fetchone()
        return int(row[0])

    def list_current(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        minimum_tier: str = "external_sandbox",
        now: datetime | None = None,
    ) -> tuple[ConnectorActionQualificationV1, ...]:
        """Return only live, currently valid qualifications for one scope."""
        expected_tier = _text(minimum_tier, "minimum_tier")
        if expected_tier not in _TIERS:
            raise ValueError("connector_qualification.required_tier_invalid")
        selector = (
            _text(tenant_id, "tenant_id"),
            _text(environment_id, "environment_id"),
        )
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT rev.payload_json
                  FROM connector_action_qualification_active_v1 active
                  JOIN connector_action_qualification_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.action_type = rev.action_type
                   AND active.qualification_hash = rev.qualification_hash
                 WHERE active.tenant_id = ? AND active.environment_id = ?
                   AND active.revoked_at = ''
                 ORDER BY active.connector_id, active.action_type
                """,
                selector,
            ).fetchall()
        records = tuple(
            ConnectorActionQualificationV1(**json.loads(row["payload_json"]))
            for row in rows
        )
        return tuple(
            self.resolve_required(
                tenant_id=record.tenant_id,
                environment_id=record.environment_id,
                connector_id=record.profile.connector_id,
                action_type=record.profile.action_type,
                connector_release_id=record.profile.connector_release_id,
                action_contract_hash=record.profile.action_contract_hash,
                implementation_build_hash=record.profile.implementation_build_hash,
                external_authority_domain_id=record.external_authority_domain_id,
                connection_binding_hash=record.connection_binding_hash,
                required_tier=expected_tier,
                now=now,
            )
            for record in records
        )


__all__ = [
    "CONSEQUENCE_PROFILE_SCHEMA_VERSION",
    "CONNECTOR_ACTION_QUALIFICATION_SCHEMA_VERSION",
    "CONNECTOR_ACTION_QUALIFICATION_MATRIX_SCHEMA_VERSION",
    "QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION",
    "QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION",
    "QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION",
    "QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION",
    "QUALIFICATION_MATRIX_DIMENSIONS",
    "ConsequenceProfileV1",
    "ConnectorActionQualificationV1",
    "ConnectorQualificationActivationContextV1",
    "ConnectorQualificationCaseEvidenceV1",
    "ConnectorQualificationMatrixV1",
    "DurableActionArtifactQualificationEvidenceResolver",
    "InMemoryQualificationEvidenceResolver",
    "SQLiteConnectorActionQualificationRegistry",
    "derive_external_effect_id",
    "issue_qualification_evidence_artifact",
    "validate_external_qualification_evidence",
]
