"""Selected-action qualification runner for bounded Action Pack pilots.

The runner emits the existing ``ConnectorActionQualificationV1`` record.  It
does not define a second pilot receipt and it does not make a generic connector
claim: one invocation is bound to one tenant, environment, connector action,
connection binding, package hash and source set.
"""
from __future__ import annotations

import base64
import binascii
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from typing import Any

from yuvin.kernel.action_governance_context import (
    GovernanceActionBindingV1,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.connector_consequence_profiles import (
    QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
    QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
    QUALIFICATION_MATRIX_DIMENSIONS,
    QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
    QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION,
    ConsequenceProfileV1,
    ConnectorActionQualificationV1,
    ConnectorQualificationActivationContextV1,
    ConnectorQualificationCaseEvidenceV1,
    ConnectorQualificationMatrixV1,
    _DIMENSION_REQUIRED_ASSERTIONS,
    issue_qualification_evidence_artifact,
)


ACTION_PACK_QUALIFICATION_EVIDENCE_BUNDLE_SCHEMA_VERSION = (
    "yuvin.action_pack_qualification_evidence_bundle.v1"
)
ACTION_PACK_DEFAULT_SCOPE_ID = "workspace-1"


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"action_pack.qualification_runner.{field_name}_required")
    return text


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_source_path(value: object) -> str:
    raw = _text(value, "source_path").replace("\\", "/")
    if raw.startswith("/") or ":" in raw:
        raise ValueError("action_pack.qualification_runner.source_path_invalid")
    path = PurePosixPath(raw)
    if any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("action_pack.qualification_runner.source_path_invalid")
    return path.as_posix()


def _decode_bundle_bytes(value: object, field_name: str) -> bytes:
    if not isinstance(value, Mapping):
        raise ValueError(
            f"action_pack.qualification_runner.{field_name}_blob_required"
        )
    payload = dict(value)
    if _text(payload.get("encoding"), f"{field_name}.encoding") != "base64":
        raise ValueError(
            f"action_pack.qualification_runner.{field_name}_encoding_invalid"
        )
    content = str(payload.get("content") or "").strip()
    if not content:
        raise ValueError(
            f"action_pack.qualification_runner.{field_name}_content_required"
        )
    try:
        decoded = base64.b64decode(content.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError(
            f"action_pack.qualification_runner.{field_name}_base64_invalid"
        ) from exc
    if not decoded:
        raise ValueError(
            f"action_pack.qualification_runner.{field_name}_content_required"
        )
    return decoded


@dataclass(frozen=True)
class ActionPackQualificationCaseObservationV1:
    dimension: str
    case_id: str
    disposition: str
    source_bound_verified_count: int
    provider_effect_count: int
    duplicate_effect_count: int
    false_verified_count: int
    assertions: Mapping[str, bool]
    evidence_payloads: tuple[Mapping[str, Any], ...] = ()
    not_applicable_reason_code: str = ""
    not_applicable_authority_hash: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "dimension", _text(self.dimension, "dimension"))
        object.__setattr__(self, "case_id", _text(self.case_id, "case_id"))
        object.__setattr__(self, "disposition", _text(self.disposition, "disposition"))
        if self.dimension not in QUALIFICATION_MATRIX_DIMENSIONS:
            raise ValueError("action_pack.qualification_runner.dimension_unknown")
        assertions = {str(key): bool(value) for key, value in dict(self.assertions or {}).items()}
        missing = [
            assertion
            for assertion in _DIMENSION_REQUIRED_ASSERTIONS[self.dimension]
            if assertions.get(assertion) is not True
        ]
        if self.disposition == "passed" and missing:
            raise ValueError("action_pack.qualification_runner.required_assertion_missing:" + ",".join(missing))
        object.__setattr__(self, "assertions", assertions)
        object.__setattr__(self, "evidence_payloads", tuple(dict(item) for item in self.evidence_payloads or ()))


@dataclass(frozen=True)
class ActionPackQualificationEvidenceInputsV1:
    tested_source_commit: str
    package_bytes: bytes
    source_files: Mapping[str, bytes]
    case_observations: tuple[ActionPackQualificationCaseObservationV1, ...]
    issued_at: str = ""
    expires_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "tested_source_commit", _text(self.tested_source_commit, "tested_source_commit").lower())
        if len(self.tested_source_commit) != 40 or any(ch not in "0123456789abcdef" for ch in self.tested_source_commit):
            raise ValueError("action_pack.qualification_runner.tested_source_commit_invalid")
        if not isinstance(self.package_bytes, bytes) or not self.package_bytes:
            raise ValueError("action_pack.qualification_runner.package_bytes_required")
        source_files = {str(path): bytes(content) for path, content in dict(self.source_files or {}).items()}
        if not source_files:
            raise ValueError("action_pack.qualification_runner.source_files_required")
        if any(not path or content == b"" for path, content in source_files.items()):
            raise ValueError("action_pack.qualification_runner.source_file_invalid")
        object.__setattr__(self, "source_files", source_files)
        observations = tuple(
            item
            if isinstance(item, ActionPackQualificationCaseObservationV1)
            else ActionPackQualificationCaseObservationV1(**dict(item))
            for item in self.case_observations
        )
        if {item.dimension for item in observations} != set(QUALIFICATION_MATRIX_DIMENSIONS):
            raise ValueError("connector_qualification.qualification_matrix_incomplete")
        object.__setattr__(self, "case_observations", observations)


def _evidence_inputs_from_bundle(
    bundle: Mapping[str, Any],
) -> ActionPackQualificationEvidenceInputsV1:
    payload = dict(bundle)
    if (
        payload.get("schema_version")
        != ACTION_PACK_QUALIFICATION_EVIDENCE_BUNDLE_SCHEMA_VERSION
    ):
        raise ValueError(
            "action_pack.qualification_runner.evidence_bundle_schema_invalid"
        )
    source_rows = payload.get("source_files")
    if not isinstance(source_rows, list):
        raise ValueError(
            "action_pack.qualification_runner.source_files_list_required"
        )
    source_files: dict[str, bytes] = {}
    for row in source_rows:
        if not isinstance(row, Mapping):
            raise ValueError(
                "action_pack.qualification_runner.source_file_mapping_required"
            )
        source_path = _safe_source_path(row.get("path"))
        if source_path in source_files:
            raise ValueError(
                "action_pack.qualification_runner.source_file_duplicate"
            )
        source_files[source_path] = _decode_bundle_bytes(row, "source_file")
    observations = payload.get("case_observations")
    if not isinstance(observations, list):
        raise ValueError(
            "action_pack.qualification_runner.case_observations_list_required"
        )
    return ActionPackQualificationEvidenceInputsV1(
        tested_source_commit=str(payload.get("tested_source_commit") or ""),
        package_bytes=_decode_bundle_bytes(
            payload.get("package_artifact"),
            "package_artifact",
        ),
        source_files=source_files,
        case_observations=tuple(observations),
        issued_at=str(payload.get("issued_at") or ""),
        expires_at=str(payload.get("expires_at") or ""),
    )


@dataclass(frozen=True)
class ActionPackQualificationResultV1:
    record: ConnectorActionQualificationV1
    activation_context: ConnectorQualificationActivationContextV1
    tested_source_hashes: tuple[str, ...]
    activated: bool
    governance_binding_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.selected_action_qualification_result.v1",
            "qualification_started": False,
            "activated": self.activated,
            "successful": False,
            "qualification_hash": self.record.qualification_hash,
            "tenant_id": self.record.tenant_id,
            "environment_id": self.record.environment_id,
            "connector_id": self.record.profile.connector_id,
            "action_type": self.record.profile.action_type,
            "qualification_tier": self.record.qualification_tier,
            "tested_source_commit": self.record.tested_source_commit,
            "tested_package_hash": self.record.tested_package_hash,
            "tested_source_hashes": list(self.record.tested_source_hashes),
            "connection_binding_hash": self.record.connection_binding_hash,
            "governance_binding_hash": self.governance_binding_hash,
            "reason_code": "qualification_record_activated",
            "next_safe_step": "Reconcile runtime readiness for this exact action and run the operator drill.",
            "secret_values": "<never emitted>",
        }


class ActionPackQualificationRunner:
    def __init__(
        self,
        *,
        bundle_registry: Any,
        connection_binding_store: Any,
        qualification_registry: Any,
        evidence_resolver: Any,
        activation_context_publisher: Callable[[ConnectorActionQualificationV1, ConnectorQualificationActivationContextV1], None],
        issuer_key_id: str,
        issuer_signing_key: bytes,
        executor_identity_id: str,
        executor_key_id: str,
        executor_signing_key: bytes,
        validator_identity_id: str,
        validator_key_id: str,
        validator_signing_key: bytes,
        qualification_signer_identity_id: str,
        governance_binding_store: Any | None = None,
        default_scope_id: str = ACTION_PACK_DEFAULT_SCOPE_ID,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.bundle_registry = bundle_registry
        self.connection_binding_store = connection_binding_store
        self.qualification_registry = qualification_registry
        self.evidence_resolver = evidence_resolver
        self.activation_context_publisher = activation_context_publisher
        self.issuer_key_id = _text(issuer_key_id, "issuer_key_id")
        self.issuer_signing_key = bytes(issuer_signing_key)
        self.executor_identity_id = _text(executor_identity_id, "executor_identity_id")
        self.executor_key_id = _text(executor_key_id, "executor_key_id")
        self.executor_signing_key = bytes(executor_signing_key)
        self.validator_identity_id = _text(validator_identity_id, "validator_identity_id")
        self.validator_key_id = _text(validator_key_id, "validator_key_id")
        self.validator_signing_key = bytes(validator_signing_key)
        self.qualification_signer_identity_id = _text(
            qualification_signer_identity_id,
            "qualification_signer_identity_id",
        )
        self.governance_binding_store = governance_binding_store
        self.default_scope_id = _text(default_scope_id, "default_scope_id")
        self._clock = clock or _now_utc

    def qualify(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        connection_id: str,
        evidence: ActionPackQualificationEvidenceInputsV1,
    ) -> ActionPackQualificationResultV1:
        tenant = _text(tenant_id, "tenant_id")
        environment = _text(environment_id, "environment_id")
        connector = _text(connector_id, "connector_id")
        action = _text(action_type, "action_type")
        bundle = self.bundle_registry.get_active(
            tenant_id=tenant,
            environment_id=environment,
            connector_id=connector,
        )
        contract = bundle.action_contract_map.get(action)
        if contract is None:
            raise ValueError("action_pack.qualification_runner.action_not_in_active_bundle")
        connection_binding = self.connection_binding_store.get(
            tenant_id=tenant,
            connection_id=_text(connection_id, "connection_id"),
        )
        if connection_binding is None:
            raise ValueError("action_pack.qualification_runner.connection_not_found")
        if (
            connection_binding.connector_id != connector
            or connection_binding.connector_release_id != contract.connector_release_id
        ):
            raise ValueError("action_pack.qualification_runner.connection_scope_mismatch")
        if connection_binding.status != "ready" or connection_binding.scope_drift:
            raise ValueError("action_pack.qualification_runner.connection_not_ready")

        profile = self._profile(contract=contract)
        provider_account_scope_hash = sha256_payload(
            {
                "external_authority_domain_id": (
                    connection_binding.external_authority_domain_id
                ),
                "allowed_resources": list(connection_binding.allowed_resources),
            }
        )
        credential_scope_hash = sha256_payload(
            {
                "required_scopes": list(connection_binding.required_scopes),
                "secret_names": [ref.name for ref in connection_binding.secret_refs],
            }
        )
        common = {
            "tenant_id": tenant,
            "environment_id": environment,
            "connector_id": connector,
            "action_type": action,
            "external_authority_domain_id": (
                connection_binding.external_authority_domain_id
            ),
            "connector_release_id": contract.connector_release_id,
            "action_contract_hash": contract.contract_hash,
            "implementation_build_hash": contract.connector_implementation_hash,
            "tested_source_commit": evidence.tested_source_commit,
            "connection_binding_hash": connection_binding.binding_hash,
            "provider_account_scope_hash": provider_account_scope_hash,
            "credential_scope_hash": credential_scope_hash,
        }
        package_digest = self.evidence_resolver.add(evidence.package_bytes)
        package_hash = self.evidence_resolver.add(
            {
                "schema_version": QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
                **common,
                "tested_package_hash": "",
                "package_digest": package_digest,
                "built_from_clean_tree": True,
            }
        )
        full_common = {**common, "tested_package_hash": package_hash}
        source_hashes = tuple(
            self.evidence_resolver.add(
                {
                    "schema_version": QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION,
                    **full_common,
                    "source_path": path,
                    "source_content_hash": self.evidence_resolver.add(content),
                }
            )
            for path, content in sorted(evidence.source_files.items())
        )
        case_evidence = self._case_evidence(
            common_bindings=full_common,
            observations=evidence.case_observations,
        )
        matrix = ConnectorQualificationMatrixV1.issue(cases=case_evidence)
        campaign_hash = self.evidence_resolver.add(
            issue_qualification_evidence_artifact(
                {
                    "schema_version": QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
                    **full_common,
                    "case_evidence_hashes": [case.evidence_hash for case in matrix.cases],
                    "tested_source_hashes": list(source_hashes),
                    "evidence_artifact_hashes": [
                        self.evidence_resolver.add(
                            {
                                "schema_version": "yuvin.selected_action_qualification_manifest.v1",
                                "case_count": len(matrix.cases),
                                "matrix_hash": matrix.matrix_hash,
                            }
                        )
                    ],
                },
                executor_identity_id=self.executor_identity_id,
                executor_key_id=self.executor_key_id,
                executor_signing_key=self.executor_signing_key,
                validator_identity_id=self.validator_identity_id,
                validator_key_id=self.validator_key_id,
                validator_signing_key=self.validator_signing_key,
            )
        )
        issued = self._clock().astimezone(timezone.utc)
        issued_at = evidence.issued_at or _iso(issued)
        expires_at = evidence.expires_at or _iso(issued + timedelta(days=90))
        record = ConnectorActionQualificationV1.issue_trusted(
            tenant_id=tenant,
            environment_id=environment,
            profile=profile,
            external_authority_domain_id=connection_binding.external_authority_domain_id,
            connection_binding_hash=connection_binding.binding_hash,
            credential_scope_hash=credential_scope_hash,
            qualification_tier="external_sandbox",
            provider_account_scope_hash=provider_account_scope_hash,
            tested_source_commit=evidence.tested_source_commit,
            tested_package_hash=package_hash,
            tested_source_hashes=source_hashes,
            campaign_hash=campaign_hash,
            negative_case_ids=tuple(case.case_id for case in matrix.cases),
            qualification_matrix=matrix,
            executor_identity_id=self.executor_identity_id,
            validator_identity_id=self.validator_identity_id,
            validator_key_id=self.validator_key_id,
            qualification_signer_identity_id=self.qualification_signer_identity_id,
            issued_at=issued_at,
            expires_at=expires_at,
            issuer_key_id=self.issuer_key_id,
            signing_key=self.issuer_signing_key,
        )
        context = ConnectorQualificationActivationContextV1(
            tested_source_commit=evidence.tested_source_commit,
            tested_package_hash=package_hash,
            connection_binding_hash=connection_binding.binding_hash,
            provider_account_scope_hash=provider_account_scope_hash,
            credential_scope_hash=credential_scope_hash,
        )
        self.activation_context_publisher(record, context)
        activated = self.qualification_registry.activate(record)
        governance_binding_hash = self._activate_governance_binding(
            bundle=bundle,
            contract=contract,
            connection_binding=connection_binding,
            qualification=activated,
        )
        return ActionPackQualificationResultV1(
            record=activated,
            activation_context=context,
            tested_source_hashes=source_hashes,
            activated=True,
            governance_binding_hash=governance_binding_hash,
        )

    def _activate_governance_binding(
        self,
        *,
        bundle: Any,
        contract: Any,
        connection_binding: Any,
        qualification: ConnectorActionQualificationV1,
    ) -> str:
        activate = getattr(self.governance_binding_store, "activate", None)
        if not callable(activate):
            return ""
        workflow_id = f"{contract.connector_id}.{contract.action_type}"
        action_slug = str(contract.action_type).replace("_", "-")
        binding = GovernanceActionBindingV1.issue(
            tenant_id=qualification.tenant_id,
            environment=qualification.environment_id,
            scope_id=self.default_scope_id,
            connector_id=contract.connector_id,
            action_type=contract.action_type,
            workflow_id=workflow_id,
            workflow_revision_id=str(getattr(bundle, "release_hash", "")),
            policy_id=f"{contract.connector_id}-{action_slug}-policy",
            approval_route_id=f"{contract.connector_id}-{action_slug}-approval",
            connection_binding_hash=connection_binding.binding_hash,
            activated_by=f"qualification:{qualification.qualification_hash}",
            activated_at=qualification.issued_at,
        )
        activate(binding)
        return binding.binding_hash

    def _profile(self, *, contract: Any) -> ConsequenceProfileV1:
        return ConsequenceProfileV1.issue(
            profile_id=f"{contract.connector_id}.{contract.action_type}@selected-action",
            connector_id=contract.connector_id,
            action_type=contract.action_type,
            connector_release_id=contract.connector_release_id,
            action_contract_hash=contract.contract_hash,
            implementation_build_hash=contract.connector_implementation_hash,
            provider_idempotency_semantics="PROVIDER_IDEMPOTENT",
            unsafe_retry_class="READBACK_BEFORE_RETRY",
            effect_identity_fields=tuple(
                contract.idempotency_fields or contract.readback_identity_fields
            ),
            partial_effect_modes=("provider_response_lost", "partial_effect"),
            response_ambiguity_modes=("timeout_after_provider",),
            source_reader_release_id=f"{contract.connector_id}.{contract.action_type}.reader@1",
            source_readback_profile_hash=sha256_payload(
                {
                    "connector_id": contract.connector_id,
                    "action_type": contract.action_type,
                    "readback_identity_fields": list(contract.readback_identity_fields),
                }
            ),
            settlement_model="source_readback_required",
            reversibility_class="reversible",
            compensation_program_id=f"{contract.connector_id}.{contract.action_type}.compensation@1",
            authority_dimensions=("connector_account", "resource_scope"),
            exposure_dimensions=(f"{contract.connector_id}.{contract.action_type}",),
            egress_policy_hash=sha256_payload("selected-action-egress-policy"),
            credential_broker_policy_hash=sha256_payload("selected-action-credential-policy"),
        )

    def _case_evidence(
        self,
        *,
        common_bindings: Mapping[str, Any],
        observations: tuple[ActionPackQualificationCaseObservationV1, ...],
    ) -> tuple[ConnectorQualificationCaseEvidenceV1, ...]:
        cases: list[ConnectorQualificationCaseEvidenceV1] = []
        for observation in observations:
            nested_hashes = tuple(
                self.evidence_resolver.add(
                    {
                        "schema_version": "yuvin.selected_action_case_observation.v1",
                        "dimension": observation.dimension,
                        "case_id": observation.case_id,
                        "payload": dict(payload),
                    }
                )
                for payload in observation.evidence_payloads
            ) or (
                self.evidence_resolver.add(
                    {
                        "schema_version": "yuvin.selected_action_case_observation.v1",
                        "dimension": observation.dimension,
                        "case_id": observation.case_id,
                    }
                ),
            )
            artifact = issue_qualification_evidence_artifact(
                {
                    "schema_version": QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
                    **dict(common_bindings),
                    "dimension": observation.dimension,
                    "case_id": observation.case_id,
                    "disposition": observation.disposition,
                    "source_bound_verified_count": observation.source_bound_verified_count,
                    "provider_effect_count": observation.provider_effect_count,
                    "duplicate_effect_count": observation.duplicate_effect_count,
                    "false_verified_count": observation.false_verified_count,
                    "not_applicable_reason_code": observation.not_applicable_reason_code,
                    "not_applicable_authority_hash": observation.not_applicable_authority_hash,
                    "assertions": dict(observation.assertions),
                    "evidence_artifact_hashes": list(nested_hashes),
                },
                executor_identity_id=self.executor_identity_id,
                executor_key_id=self.executor_key_id,
                executor_signing_key=self.executor_signing_key,
                validator_identity_id=self.validator_identity_id,
                validator_key_id=self.validator_key_id,
                validator_signing_key=self.validator_signing_key,
            )
            cases.append(
                ConnectorQualificationCaseEvidenceV1(
                    dimension=observation.dimension,
                    case_id=observation.case_id,
                    disposition=observation.disposition,
                    evidence_hash=self.evidence_resolver.add(artifact),
                    source_bound_verified_count=observation.source_bound_verified_count,
                    provider_effect_count=observation.provider_effect_count,
                    duplicate_effect_count=observation.duplicate_effect_count,
                    false_verified_count=observation.false_verified_count,
                    not_applicable_reason_code=observation.not_applicable_reason_code,
                    not_applicable_authority_hash=observation.not_applicable_authority_hash,
                )
            )
        return tuple(cases)


class ActionPackQualificationApiRunner:
    """API-facing adapter for selected Action Pack qualification.

    The adapter does not execute arbitrary provider code.  It accepts a complete
    secret-free evidence bundle, checks the exact connection/resource scope,
    delegates signed qualification issuance to ``ActionPackQualificationRunner``,
    and can reconcile the derived runtime binding after activation.
    """

    def __init__(
        self,
        *,
        qualification_runner: ActionPackQualificationRunner,
        runtime_reconciler: Callable[..., Any] | None = None,
    ) -> None:
        self.qualification_runner = qualification_runner
        self.runtime_reconciler = runtime_reconciler

    def qualify_from_api(
        self,
        payload: Mapping[str, Any],
        *,
        actor: Any,
    ) -> dict[str, Any]:
        body = dict(payload or {})
        tenant = _text(getattr(actor, "tenant_id", ""), "actor_tenant_id")
        supplied_tenant = str(body.get("tenant_id") or "").strip()
        if supplied_tenant and supplied_tenant != tenant:
            raise ValueError("action_pack.qualification_runner.tenant_mismatch")
        environment = _text(body.get("environment"), "environment")
        connector = _text(body.get("connector_id"), "connector_id")
        action = _text(body.get("action_type"), "action_type")
        connection_id = _text(body.get("connection_id"), "connection_id")
        resource = _text(body.get("resource"), "resource")
        if body.get("confirm_external_effects") is not True:
            raise ValueError(
                "action_pack.qualification_runner.external_effect_confirmation_required"
            )
        max_effect_count = body.get("max_effect_count")
        if (
            isinstance(max_effect_count, bool)
            or not isinstance(max_effect_count, int)
            or max_effect_count <= 0
            or max_effect_count > 10
        ):
            raise ValueError("action_pack.qualification_runner.max_effect_count_invalid")
        raw_evidence = body.get("qualification_evidence") or body.get("evidence_bundle")
        if not isinstance(raw_evidence, Mapping):
            raise ValueError("action_pack.qualification_runner.evidence_bundle_required")
        binding = self.qualification_runner.connection_binding_store.get(
            tenant_id=tenant,
            connection_id=connection_id,
        )
        if binding is None:
            raise ValueError("action_pack.qualification_runner.connection_not_found")
        if resource not in set(binding.allowed_resources):
            raise ValueError("action_pack.qualification_runner.resource_scope_mismatch")
        result = self.qualification_runner.qualify(
            tenant_id=tenant,
            environment_id=environment,
            connector_id=connector,
            action_type=action,
            connection_id=connection_id,
            evidence=_evidence_inputs_from_bundle(raw_evidence),
        )
        projection = result.to_dict()
        projection["successful"] = bool(result.activated)
        projection["connector_invoked"] = False
        projection["evidence_bundle_admitted"] = True
        projection["qualification_registry_mutated"] = True
        runtime_ready = False
        runtime_reason_codes: list[str] = []
        if self.runtime_reconciler is not None:
            runtime_report = self.runtime_reconciler(
                tenant_id=tenant,
                environment_id=environment,
                connector_id=connector,
                action_type=action,
            )
            runtime_ready, runtime_reason_codes = self._runtime_projection(
                runtime_report,
                connector_id=connector,
                action_type=action,
            )
            projection["runtime_reconciled"] = True
        else:
            projection["runtime_reconciled"] = False
        projection["runtime_binding_ready"] = runtime_ready
        projection["runtime_reason_codes"] = runtime_reason_codes
        if runtime_ready:
            projection["next_safe_step"] = (
                "Run the operator drill for this exact action, connection, tenant, and environment."
            )
        return projection

    @staticmethod
    def _runtime_projection(
        report: Any,
        *,
        connector_id: str,
        action_type: str,
    ) -> tuple[bool, list[str]]:
        if isinstance(report, Mapping):
            payload = dict(report)
        elif hasattr(report, "to_dict"):
            payload = dict(report.to_dict())
        else:
            payload = {}
        if "ready" in payload:
            return bool(payload.get("ready")), [
                str(item)
                for item in payload.get("reason_codes") or ()
                if str(item).strip()
            ]
        rows = payload.get("readiness")
        if not isinstance(rows, list):
            rows = payload.get("action_pack_runtime_readiness")
        if not isinstance(rows, list):
            return False, []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if (
                str(row.get("connector_id") or "") == connector_id
                and str(row.get("action_type") or "") == action_type
            ):
                return bool(row.get("ready")), [
                    str(item)
                    for item in row.get("reason_codes") or ()
                    if str(item).strip()
                ]
        return False, ["action_pack.runtime_readiness_row_missing"]


__all__ = [
    "ACTION_PACK_QUALIFICATION_EVIDENCE_BUNDLE_SCHEMA_VERSION",
    "ActionPackQualificationApiRunner",
    "ActionPackQualificationCaseObservationV1",
    "ActionPackQualificationEvidenceInputsV1",
    "ActionPackQualificationResultV1",
    "ActionPackQualificationRunner",
]
